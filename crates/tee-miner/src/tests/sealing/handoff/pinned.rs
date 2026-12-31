//! T §6.2 steps 2, 3 and 5: A pins B's attested TLS key on every connection of a handoff. The other
//! server of these tests signs its certificate with its own key and passes B's own true answers on,
//! so nothing but its TLS key differs from B's manifest.
use super::*;
use std::collections::VecDeque;

/// The ports of the next connections of A to its handoff target; the last one stays.
type Plan = Arc<Mutex<VecDeque<u16>>>;

fn plan(ports: impl Into<VecDeque<u16>>) -> Plan {
    Arc::new(Mutex::new(ports.into()))
}

/// Passes each connection on to the next port of `plan`. Returns its own port.
async fn in_turn(plan: Plan) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut from, _) = listener.accept().await.unwrap();
            let next = {
                let mut plan = plan.lock().unwrap();
                match plan.len() {
                    1 => plan[0],
                    _ => plan.pop_front().unwrap(),
                }
            };
            tokio::spawn(async move {
                let mut into = tokio::net::TcpStream::connect(("127.0.0.1", next))
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut from, &mut into).await;
            });
        }
    });
    port
}

struct Other {
    port: u16,
    /// The path of every request that reached it.
    seen: Arc<Mutex<Vec<String>>>,
}

/// The other server. It answers `import/finish` with 200 itself and keeps it from B.
async fn other(b: &Instance) -> Other {
    let identity = crate::tls::TlsIdentity::new().unwrap();
    let certificate = (*identity.self_signed().unwrap()).clone();
    let seen = Arc::<Mutex<Vec<String>>>::default();
    let record = seen.clone();
    let pass = move |request: axum::extract::Request, next: axum::middleware::Next| {
        let path = request.uri().path().to_owned();
        record.lock().unwrap().push(path.clone());
        async move {
            match path.as_str() {
                "/v1/import/finish" => axum::response::Response::new("{}".into()),
                _ => next.run(request).await,
            }
        }
    };
    let router = b.stand.key_mark.clone().operator_router();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(crate::tls::serve(
        listener,
        router.layer(axum::middleware::from_fn(pass)),
        Arc::new(rustls::sign::SingleCertAndKey::from(certificate)),
        b.serving.subscribe(),
    ));
    Other { port, seen }
}

/// A with its disk, bound and with the state of its seller program, a fresh B, the other server and
/// the plan of A's connections.
struct Pair {
    a: Instance,
    a_disk: Disk,
    b: Instance,
    other: Other,
    plan: Plan,
    owner: SigningKey,
}

async fn pair() -> Pair {
    let b = instance(&Disk::new(), &TestChip::new(2), true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let other = other(&b).await;
    let plan = plan([b.port]);
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &owner, in_turn(plan.clone()).await).await;
    Pair {
        a,
        a_disk,
        b,
        other,
        plan,
        owner,
    }
}

impl Pair {
    /// A's handoff to B's `sign` while A's connections go to `ports` in turn.
    async fn handoff(&self, sign: [u8; 32], ports: impl Into<VecDeque<u16>>) -> Answer {
        *self.plan.lock().unwrap() = ports.into();
        self.other.seen.lock().unwrap().clear();
        handoff(
            &self.a.stand,
            &self.owner,
            2,
            plaintext(sign, &measurements()),
        )
        .await
    }

    fn seen(&self) -> Vec<String> {
        self.other.seen.lock().unwrap().clone()
    }
}

/// Step 3: B's true evidence over a connection of another key is no B. A sends it no keys, is not
/// frozen by the attempt and still serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_peer_with_another_tls_key_than_its_manifest_gets_no_keys() {
    let pair = pair().await;
    let (sign, b_sign) = (pair.a.stand.sign(), pair.b.stand.sign());
    let slots = pair.a_disk.seqs();
    let answer = pair.handoff(b_sign, [pair.other.port]).await;
    refused(answer, 403, "peer_rejected");
    assert_eq!(pair.seen(), ["/v1/import/start"], "no keys left A");
    assert_eq!(pair.b.stand.sign(), b_sign);
    assert!(!frozen(&pair.a.stand));
    assert_eq!(pair.a_disk.seqs(), slots);
    let answer = pair.handoff(b_sign, [pair.b.port]).await;
    assert_eq!(answer, (200, json_body(json!({"seq":2}))));
    assert_eq!(pair.b.stand.sign(), sign);
    assert_eq!(pair.a_disk.seqs(), [None, None]);
}

/// Steps 2 and 5: the answer of another key to `import/finish` is no success of B. A erases
/// nothing and stays frozen until B itself resolves the handoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_finish_answered_by_another_tls_key_erases_nothing() {
    let pair = pair().await;
    let (sign, b_sign) = (pair.a.stand.sign(), pair.b.stand.sign());
    let answer = pair.handoff(b_sign, [pair.b.port, pair.other.port]).await;
    refused(answer, 502, "peer_error");
    assert!(
        pair.seen().is_empty(),
        "the other server must never receive the finish"
    );
    assert_eq!(pair.b.stand.sign(), b_sign);
    assert!(frozen(&pair.a.stand));
    assert_ne!(pair.a_disk.seqs(), [None, None]);
    refused(pair.a.stand.put("seller", b"later").await, 503, "not_ready");
    let restored = Store::start(std::slice::from_ref(&pair.a_disk.path), TestChip::new(1));
    let bound = pair.b.stand.miner().tls_identity.spki_sha256();
    assert_eq!(restored.state.unwrap().keys_left, BTreeSet::from([bound]));
    let answer = pair.handoff(b_sign, [pair.b.port]).await;
    assert_eq!(answer, (200, json_body(json!({"seq":2}))));
    assert_eq!(pair.b.stand.sign(), sign);
    assert_eq!(pair.a_disk.seqs(), [None, None]);
}

/// Steps 3 and 5: B holds the keys and A never heard of it. B's true `done`, and its true owner
/// binding, over a connection of another key erase nothing; over B's own key they end the handoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_done_over_another_tls_key_erases_nothing() {
    let pair = pair().await;
    let (sign, b_sign) = (pair.a.stand.sign(), pair.b.stand.sign());
    let silent = unanswering(&pair.b).await;
    let mut lost = Box::pin(pair.handoff(b_sign, [silent]));
    taken(&pair.b.stand, sign, &mut lost).await;
    drop(lost);
    let slots = pair.a_disk.seqs();
    for (ports, status, code, seen) in [
        (
            [pair.other.port, pair.b.port],
            403,
            "peer_rejected",
            Some("/v1/import/start".to_owned()),
        ),
        ([pair.b.port, pair.other.port], 502, "peer_error", None),
    ] {
        refused(pair.handoff(b_sign, ports).await, status, code);
        assert_eq!(pair.seen(), seen.as_slice());
        assert!(frozen(&pair.a.stand), "{seen:?}");
        assert_eq!(pair.a_disk.seqs(), slots, "{seen:?}");
    }
    let answer = pair.handoff(b_sign, [pair.b.port]).await;
    assert_eq!(answer, (200, json_body(json!({"seq":2}))));
    assert_eq!(pair.b.stand.sign(), sign);
    assert_eq!(pair.a_disk.seqs(), [None, None]);
}

/// Step 5 (TM-24): from the last erase to its exit A seals nothing of the state it gave away, and a
/// restart finds no key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tm24_after_the_last_erase_nothing_brings_a_state_back() {
    let pair = pair().await;
    let (sign, b_sign) = (pair.a.stand.sign(), pair.b.stand.sign());
    let answer = pair.handoff(b_sign, [pair.b.port]).await;
    assert_eq!(answer, (200, json_body(json!({"seq":2}))));
    assert_eq!(pair.b.stand.sign(), sign);
    assert_eq!(pair.a_disk.seqs(), [None, None]);
    let a = &pair.a.stand;
    refused(a.put("seller", b"later").await, 503, "not_ready");
    refused(a.key("offer").await, 503, "not_ready");
    refused(
        a.secret(&pair.owner, "bench", 3, b"later key").await,
        503,
        "not_ready",
    );
    admit(a, 5, &measurements()).await;
    settle().await;
    assert_eq!(pair.a_disk.seqs(), [None, None]);
    let port = pair.a.port;
    drop(pair.a);
    let again = instance(
        &pair.a_disk,
        &TestChip::new(1),
        true,
        &["seller", "beta"],
        port,
    )
    .await;
    assert!(!again.stand.restored(), "the erased authority came back");
}

/// Section 6.1, "What the host can do" (TM-06, TM-24, SEC-16): after the handoff ended, a copy of A's
/// disk from before the freeze marker still revives A on its own chip, with the `sign` that B holds,
/// its states and no freeze, and two such copies run at once. A copy with the marker comes back
/// frozen, and no copy opens on another chip.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tm06_only_a_copy_from_before_the_marker_revives_the_old_instance() {
    let pair = pair().await;
    let (sign, b_sign) = (pair.a.stand.sign(), pair.b.stand.sign());
    let before = pair.a_disk.bytes();
    let silent = unanswering(&pair.b).await;
    let mut lost = Box::pin(pair.handoff(b_sign, [silent]));
    taken(&pair.b.stand, sign, &mut lost).await;
    drop(lost);
    let marked = pair.a_disk.bytes();
    let answer = pair.handoff(b_sign, [pair.b.port]).await;
    assert_eq!(answer, (200, json_body(json!({"seq":2}))));
    assert_eq!(pair.b.stand.sign(), sign);
    assert_eq!(pair.a_disk.seqs(), [None, None]);
    let mut running = vec![];
    for (copy, chip, revived, stopped) in [
        (&before, 1, true, false),
        (&before, 1, true, false),
        (&marked, 1, true, true),
        (&before, 3, false, false),
    ] {
        let disk = Disk::new();
        disk.restore(copy);
        let tools = ["seller", "beta"];
        let chip = TestChip::new(chip);
        let again = instance(&disk, &chip, true, &tools, pair.b.port).await;
        assert_eq!(again.stand.restored(), revived);
        if !revived {
            continue;
        }
        assert_eq!((again.stand.sign(), frozen(&again.stand)), (sign, stopped));
        assert_eq!(again.stand.state().await, (200, b"own state".to_vec()));
        let later = again.stand.put("seller", b"later").await;
        if stopped {
            refused(later, 503, "not_ready");
        } else {
            assert_eq!(later.0, 200);
        }
        running.push(again);
    }
}
