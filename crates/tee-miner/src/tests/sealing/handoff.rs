//! Technical section 6.2 and section 18 item 12: handoffs between sealing
//! instances whose evidence is the verifier stand's synthetic SNP evidence,
//! never hardware evidence. Each instance serves its operator API over TLS with
//! a certificate of a test CA for 127.0.0.1, and port 8700 of a handoff target
//! stands for the port of that server.
use super::*;
use crate::{
    accounting::Record,
    crypto,
    handoff::Policy,
    seal::Sink,
    tests::{synthetic_snp, tls::Ca},
    Seed,
};
use std::{
    collections::BTreeSet,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

mod busy;

const RELEASE: [u8; 32] = [0xab; 32];
/// The `policy_critical_at` of the test image.
const POLICY_CRITICAL_AT: u64 = 9;
const TARGET: &str = "127.0.0.1:8700";

/// The `measurements` of the release that every instance runs (`TEE_Market.md` V10).
fn measurements() -> Vec<u8> {
    let uki = synthetic_snp::policy(RELEASE).snp.uki;
    json_body(json!({"os_images":[],"uki":uki}))
}

/// The JSON bytes of the collateral object of the stand's evidence.
fn collateral() -> Vec<u8> {
    serde_json::to_vec(&synthetic_snp::collateral()).unwrap()
}

/// The policy compiled into the test image: the stand's, without its release.
fn compiled() -> tee_miner_verifier::VerificationPolicy {
    let mut policy = synthetic_snp::policy(RELEASE);
    policy.snp.uki.clear();
    policy
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Instance {
    stand: Stand,
    /// The port of its operator API over TLS.
    port: u16,
    /// Stops that server and the requests it serves.
    serving: watch::Sender<bool>,
    /// While true, the instance's current view is installed again every few
    /// milliseconds, as the measured seller does at each ordinary successful
    /// P13 observation (section 10.13); a withdrawn view is not.
    refresh: watch::Sender<bool>,
}

/// An instance on `disk` and `chip` with `tools`, with the synthetic SNP
/// evidence or, without `snp`, evidence of no TEE; its handoffs go to `peer`.
async fn instance(
    disk: &Disk,
    chip: &Arc<TestChip>,
    ca: &Arc<Ca>,
    snp: bool,
    tools: &[&str],
    peer: u16,
) -> Instance {
    instance_found(
        Store::start(std::slice::from_ref(&disk.path), chip.clone()),
        ca,
        snp,
        tools,
        peer,
    )
    .await
}

/// An instance that starts with what `found` gives it.
async fn instance_found(
    found: Found,
    ca: &Arc<Ca>,
    snp: bool,
    tools: &[&str],
    peer: u16,
) -> Instance {
    let tools: Vec<String> = tools.iter().map(|tool| (*tool).to_owned()).collect();
    let policy = Policy::new_for_test(compiled(), POLICY_CRITICAL_AT, ca.certificate.der(), peer);
    let ca = ca.clone();
    let (key_mark, _failed) = KeyMark::new(found, move |seed, mut stop| {
        let profiles = json!({"v":1,"profiles":{"bench":{"plugin":"bench",
            "origins":{"api":"https://provider.invalid"},"params":{},
            "data_policy":"unspecified",
            "models":{"canonical":{"provider_model":"provider/model","reported":["provider/model"]}}}}});
        let attestor: Arc<dyn Attestor> = match snp {
            true => Arc::new(synthetic_snp::attestor()),
            false => Arc::new(MockAttestor::default()),
        };
        let seed = Seed {
            policy: Some(policy.clone()),
            ..seed
        };
        let miner = Miner::build(
            &json_body(profiles),
            tools.clone(),
            vec![Box::new(crate::tests::bench::BenchPlugin::default())],
            attestor,
            |profile, sign| Origins::with_client(profile, sign, reqwest::Client::new()),
            seed,
        )?;
        let identity = miner.tls_identity();
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(now()));
        let root = vec![ca.certificate.der().to_vec()];
        let certificates =
            crate::tls::CertificateState::new_for_test(identity.clone(), root, clock);
        let ip = vec!["127.0.0.1".to_owned()];
        let chain = ca.issue(&identity, ip, now() - 10, now() + 3600, true);
        certificates.install(chain, "127.0.0.1".parse().unwrap())?;
        let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> =
            Box::pin(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
                Ok(())
            });
        Ok((miner, Arc::new(certificates), maintain))
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (serving, stop) = watch::channel(false);
    let router = key_mark.clone().operator_router();
    tokio::spawn(crate::tls::serve(listener, router, key_mark.clone(), stop));
    let (refresh, refreshing) = watch::channel(true);
    let observed = key_mark.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let Some(generation) = observed.current() else {
                continue;
            };
            let miner = &generation.miner;
            let view = miner.admitted.lock().unwrap().clone();
            if let Some(view) = view.filter(|view| *refreshing.borrow() && !view.withdrawn) {
                miner.set_admitted(view);
            }
        }
    });
    let tasks = Arc::default();
    Instance {
        stand: Stand { key_mark, tasks },
        port,
        serving,
        refresh,
    }
}

/// A body of section 10.13 that admits the release of `measurements`.
async fn admit(stand: &Stand, critical_at: u64, measurements: &[u8]) {
    admit_view(stand, critical_at, critical_at, None, measurements).await;
}

/// A body of section 10.13 with both policy marks and the release's cutoff.
async fn admit_view(
    stand: &Stand,
    critical_at: u64,
    transfer_critical_at: u64,
    retire_at: Option<u64>,
    measurements: &[u8],
) {
    let release = json!({"release_id":hex::encode(RELEASE),
        "measurements_sha256":hex::encode(Sha256::digest(measurements)),"retire_at":retire_at});
    let body = json!({"releases":[release],"critical_at":critical_at,
        "transfer_critical_at":transfer_critical_at});
    assert_eq!(
        view(stand, body, now(), now() + 3600, SELECTION).await.0,
        200
    );
}

/// The K4 selection of the views of these tests.
const SELECTION: [u8; 32] = [0x5e; 32];

/// `PUT /v1/tool/admitted` of `body` with the view's chain time, its end and its selection.
async fn view(
    stand: &Stand,
    mut body: Value,
    chain_time: u64,
    valid_until: u64,
    selection: [u8; 32],
) -> Answer {
    body["chain_time"] = json!(chain_time);
    body["valid_until"] = json!(valid_until);
    body["policy_selection"] = json!(hex::encode(selection));
    stand
        .call("seller", Method::PUT, "/v1/tool/admitted", json_body(body))
        .await
}

/// The plaintext of a `handoff` secret to B with `sign` and `measurements`.
fn plaintext(sign: [u8; 32], measurements: &[u8]) -> Vec<u8> {
    let collateral = BASE64.encode(collateral());
    json_body(
        json!({"sign":hex::encode(sign),"measurements":BASE64.encode(measurements),
        "collateral":collateral}),
    )
}

fn secret(status: &Value, owner: &SigningKey, seq: u64, plaintext: &[u8]) -> Value {
    let keys = &status["key_manifest"];
    let [sign, kem] = ["sign", "kem"].map(|key| decode32(keys[key].as_str().unwrap()));
    secret_request(owner, sign, kem, "handoff", TARGET, seq, plaintext)
}

/// Section 10.13: the seller's `local_release` body with the release that
/// every instance runs and `measurements`.
fn local_opening(measurements: &[u8]) -> Value {
    json!({"local_release":hex::encode(RELEASE),"measurements":BASE64.encode(measurements),
        "collateral":BASE64.encode(collateral())})
}

/// The body of `import/start` from A's `sign` with `nonce` and B's public opening.
fn start_body(nonce: &str, sign: [u8; 32]) -> Vec<u8> {
    json_body(json!({"nonce":nonce,"sign":hex::encode(sign),
        "measurements":BASE64.encode(measurements()),"collateral":BASE64.encode(collateral())}))
}

/// The seller installs A's local opening with `measurements` (section 10.13).
async fn install_opening(a: &Stand, measurements: &[u8]) {
    let body = json_body(local_opening(measurements));
    let installed = a.call("seller", Method::PUT, "/v1/tool/admitted", body);
    assert_eq!(installed.await.0, 200);
}

/// A's handoff; the seller installs A's local opening first unless this
/// instance has one (it keeps none across a restart).
async fn handoff(a: &Stand, owner: &SigningKey, seq: u64, plaintext: Vec<u8>) -> Answer {
    if a.miner().local_opening().is_none() {
        install_opening(a, &measurements()).await;
    }
    handoff_as_is(a, owner, seq, plaintext).await
}

/// A's handoff with the local opening A holds now.
async fn handoff_as_is(a: &Stand, owner: &SigningKey, seq: u64, plaintext: Vec<u8>) -> Answer {
    let body = json_body(secret(&a.status().await, owner, seq, &plaintext));
    a.call("operator", Method::POST, "/v1/secrets", body).await
}

/// A's `import/start` with `nonce`, as A sends it; B's nonce.
async fn start(a: &Stand, b: &Stand, nonce: [u8; 32]) -> [u8; 32] {
    let body = start_body(&hex::encode(nonce), a.sign());
    let (status, answer) = b
        .call("operator", Method::POST, "/v1/import/start", body)
        .await;
    assert_eq!(status, 200);
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    decode32(answer["nonce"].as_str().unwrap())
}

/// The keys as A sends them, with `sign` and `sign_mark`.
fn keys(a: &Stand, sign: &[u8], sign_mark: u64) -> Vec<u8> {
    let miner = a.miner();
    let identity = miner.identity.read().unwrap();
    let binding = serde_json::to_vec(identity.owner_binding.as_ref().unwrap()).unwrap();
    let mut keys = Vec::new();
    {
        let mut put = |bytes: &[u8]| keys.extend_from_slice(bytes);
        let mut out = Sink(&mut put);
        out.field(sign);
        out.number(sign_mark);
        out.field(&binding);
        out.map(&identity.tool_state, |out, state| out.field(state));
    }
    keys
}

/// A's `import/finish` for B's `peer` nonce with `aad` and `keys`.
async fn finish(a: &Stand, b: &Stand, peer: [u8; 32], aad: &[u8], keys: Vec<u8>) -> Answer {
    let evidence = a.miner().attest_nonce(peer).await.unwrap();
    let kem = decode32(b.status().await["key_manifest"]["kem"].as_str().unwrap());
    let (enc, ct) = crypto::seal_to(&kem, b"tee-miner/v1/handoff", aad, &keys).unwrap();
    let body = json_body(
        json!({"evidence":evidence,"collateral":BASE64.encode(collateral()),
        "measurements":BASE64.encode(measurements()),"enc":hex::encode(enc),
        "ct":BASE64.encode(ct)}),
    );
    b.call("operator", Method::POST, "/v1/import/finish", body)
        .await
}

fn frozen(stand: &Stand) -> bool {
    stand.miner().records.lock().unwrap().frozen
}

/// A first start of A on its own machine, bound to `owner`, with a credential and seller
/// program states, whose handoffs go to the instance at `peer`.
async fn old_instance(disk: &Disk, ca: &Arc<Ca>, owner: &SigningKey, peer: u16) -> Instance {
    let a = instance(disk, &TestChip::new(1), ca, true, &["seller", "beta"], peer).await;
    admit(&a.stand, 5, &measurements()).await;
    install_opening(&a.stand, &measurements()).await;
    assert_eq!(a.stand.bind(owner).await.0, 200);
    assert_eq!(a.stand.secret(owner, "bench", 1, b"key").await.0, 200);
    assert_eq!(a.stand.put("seller", b"own state").await.0, 200);
    assert_eq!(a.stand.put("beta", b"beta state").await.0, 200);
    a
}

/// A second server of B's operator API that takes each `import/finish` in and never sends its
/// answer 200. Returns its port.
async fn unanswering(b: &Instance) -> u16 {
    let hold = |request: axum::extract::Request, next: axum::middleware::Next| async move {
        let finish = request.uri().path() == "/v1/import/finish";
        let response = next.run(request).await;
        if finish && response.status() == 200 {
            std::future::pending::<()>().await;
        }
        response
    };
    let router = b.stand.key_mark.clone().operator_router();
    let router = router.layer(axum::middleware::from_fn(hold));
    serve_peer_router(b, router).await
}

async fn serve_peer_router(b: &Instance, router: axum::Router) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(crate::tls::serve(
        listener,
        router,
        b.stand.key_mark.clone(),
        b.serving.subscribe(),
    ));
    port
}

/// Relays each connection to the port in `to`, and closes its connections when `to` changes.
/// Returns its port.
async fn relay(to: watch::Receiver<u16>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut from, _) = listener.accept().await.unwrap();
            let mut to = to.clone();
            let target = ("127.0.0.1", *to.borrow_and_update());
            let mut into = tokio::net::TcpStream::connect(target).await.unwrap();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut from, &mut into) => {}
                    _ = to.changed() => {}
                }
            });
        }
    });
    port
}

/// Returns once `b` holds `sign`; `answer`, the answer to A's `handoff` secret, must not come
/// before.
async fn taken(b: &Stand, sign: [u8; 32], answer: impl std::future::Future<Output = Answer>) {
    let taken = async {
        while b.sign() != sign {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        answer = answer => panic!("the secret was answered before B took the keys: {answer:?}"),
        taken = tokio::time::timeout(Duration::from_secs(10), taken) => taken.unwrap(),
    }
}

/// T §6.2: A freezes and waits until its seller program deleted its receipt; only `sign`, its
/// `sign_mark`, the owner binding and the state of B's own seller program move; B keeps its
/// `kem` and `tls`, has `last_seq` 0 and no credentials, and seals the keys; A erases both slots,
/// stays frozen, answers `{"seq"}` and exits once that answer is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_handoff_moves_only_the_keys_and_the_old_instance_erases_and_exits() {
    let ca = Arc::new(Ca::new());
    let (b_disk, b_chip) = (Disk::new(), TestChip::new(2));
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let (before, a_status) = (b.stand.status().await, a.stand.status().await);
    let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
    let request_id = "11".repeat(16);
    let record = Record {
        tool: Some("seller".to_owned()),
        result: watch::channel(None).1,
        bytes: 0,
        protected: None,
    };
    let miner = a.stand.miner();
    miner
        .records
        .lock()
        .unwrap()
        .entries
        .insert(request_id.clone(), record);
    let root = reqwest::Certificate::from_der(ca.certificate.der()).unwrap();
    let client = reqwest::Client::builder().add_root_certificate(root);
    let client = client.build().unwrap();
    let body = secret(&a_status, &owner, 2, &plaintext(b_sign, &measurements()));
    let url = format!("https://127.0.0.1:{}/v1/secrets", a.port);
    let answer = tokio::spawn(async move {
        let response = client.post(url).json(&body).send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    });
    while !frozen(&a.stand) {
        assert!(
            !answer.is_finished(),
            "the secret was answered without a freeze"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let infer = format!(
        "/v1/infer?profile=bench&model=canonical&context={}",
        "22".repeat(32)
    );
    let infer = || a.stand.call("seller", Method::POST, &infer, b"{}".to_vec());
    refused(infer().await, 503, "not_ready");
    settle().await;
    assert!(!answer.is_finished());
    assert_eq!(b.stand.sign(), b_sign);
    let receipt = format!("/v1/receipts/{request_id}");
    let deleted = a.stand.call("seller", Method::DELETE, &receipt, vec![]);
    assert_eq!(deleted.await.0, 200);
    assert_eq!(answer.await.unwrap(), (200, json_body(json!({"seq":2}))));
    let exited = tokio::time::timeout(Duration::from_secs(10), a.stand.key_mark.exited());
    exited.await.unwrap();
    assert_eq!(a_disk.seqs(), [None, None]);
    refused(infer().await, 503, "not_ready");
    let after = b.stand.status().await;
    assert_eq!(after["key_manifest"]["sign"], json!(hex::encode(sign)));
    let owner_key = json!(hex::encode(owner.verifying_key().to_bytes()));
    assert_eq!(after["key_manifest"]["operator"], owner_key);
    for key in ["kem", "tls_spki_sha256"] {
        assert_eq!(
            after["key_manifest"][key], before["key_manifest"][key],
            "{key}"
        );
    }
    assert_eq!(after["owner_binding"], a_status["owner_binding"]);
    assert_eq!(after["last_seq"], 0);
    assert_eq!(after["profiles"]["bench"]["ready"], false);
    assert_eq!(b.stand.state().await, (200, b"own state".to_vec()));
    drop(b);
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller"], 0).await;
    assert_eq!(b.stand.sign(), sign);
}

/// T §6.2 and §18 item 12: A restarts frozen after B takes the keys. The retry ends with
/// `done`, and A then erases both slots; both roles are refused without a body of §10.13.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_handoff_repeated_after_a_crash_ends_with_done() {
    let ca = Arc::new(Ca::new());
    let (b_disk, b_chip) = (Disk::new(), TestChip::new(2));
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller", "beta"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, unanswering(&b).await).await;
    let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
    let mut answer = Box::pin(handoff(
        &a.stand,
        &owner,
        2,
        plaintext(b_sign, &measurements()),
    ));
    taken(&b.stand, sign, &mut answer).await;
    drop(answer);
    drop((a, b));
    // A stopped without step 5; restart it from the slots that it left.
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller", "beta"], 0).await;
    let a = instance(
        &a_disk,
        &TestChip::new(1),
        &ca,
        true,
        &["seller", "beta"],
        b.port,
    )
    .await;
    assert_eq!((a.stand.sign(), b.stand.sign()), (sign, sign));
    assert!(frozen(&a.stand));
    refused(a.stand.put("seller", b"later").await, 503, "not_ready");
    assert_eq!(a.stand.state().await, (200, b"own state".to_vec()));
    tokio::time::timeout(Duration::from_secs(10), async {
        while a
            .stand
            .miner()
            .profile("bench")
            .unwrap()
            .session
            .read()
            .unwrap()
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let infer = format!(
        "/v1/infer?profile=bench&model=canonical&context={}",
        "22".repeat(32)
    );
    refused(
        a.stand
            .call("seller", Method::POST, &infer, b"{}".to_vec())
            .await,
        503,
        "not_ready",
    );
    refused(
        handoff(&a.stand, &owner, 3, plaintext(b_sign, &measurements())).await,
        403,
        "peer_rejected",
    );
    let body = start_body(&"51".repeat(32), sign);
    let started = b
        .stand
        .call("operator", Method::POST, "/v1/import/start", body.clone());
    refused(started.await, 403, "peer_rejected");
    admit(&b.stand, 5, &measurements()).await;
    let started = b
        .stand
        .call("operator", Method::POST, "/v1/import/start", body);
    let started: Value = serde_json::from_slice(&started.await.1).unwrap();
    assert_eq!(
        (started["done"].clone(), started.get("nonce")),
        (json!(true), None)
    );
    admit(&a.stand, 5, &measurements()).await;
    assert_ne!(a_disk.seqs(), [None, None]);
    let answer = handoff(&a.stand, &owner, 3, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await, (200, json_body(json!({"seq":3}))));
    assert_eq!(a_disk.seqs(), [None, None]);
    assert!(
        Store::start(std::slice::from_ref(&a_disk.path), TestChip::new(1))
            .state
            .is_none()
    );
}

/// T §6.2 steps 2 and 3 and §18 item 12, on A: a peer whose attested `sign` is not the
/// secret's, and an A whose body's `critical_at` is greater than its `policy_critical_at`,
/// answer `403 peer_rejected`; a B opening whose measurements differ from the admitted ones, or
/// a B of no TEE, fails B's own appraisal at `import/start`, so A answers `502 peer_error`; a
/// plaintext of another form answers `400 bad_secret`. Nothing moves, A ends its freeze and
/// keeps its state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_old_instance_refuses_a_peer_that_fails_its_checks() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let no_tee = instance(&Disk::new(), &TestChip::new(3), &ca, false, &["seller"], 0).await;
    admit(&no_tee.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let (a_disk, b_sign) = (Disk::new(), b.stand.sign());
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let to_no_tee = old_instance(&Disk::new(), &ca, &owner, no_tee.port).await;
    let mut other = measurements();
    other.push(b' ');
    let slots = a_disk.seqs();
    let unchanged = |a: &Instance| {
        assert_eq!(b.stand.sign(), b_sign);
        assert!(!frozen(&a.stand));
        assert_eq!(a_disk.seqs(), slots);
    };
    refused(
        handoff(&a.stand, &owner, 2, b"{}".to_vec()).await,
        400,
        "bad_secret",
    );
    unchanged(&a);
    // B appraises itself with the opening A passes (step 2) and refuses it
    // first: A answers `502 peer_error`.
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &other));
    refused(answer.await, 502, "peer_error");
    unchanged(&a);
    let answer = handoff(&a.stand, &owner, 2, plaintext([0x55; 32], &measurements()));
    refused(answer.await, 403, "peer_rejected");
    unchanged(&a);
    let no_tee_sign = no_tee.stand.sign();
    let answer = handoff(
        &to_no_tee.stand,
        &owner,
        2,
        plaintext(no_tee_sign, &measurements()),
    );
    refused(answer.await, 502, "peer_error");
    assert_eq!(no_tee.stand.sign(), no_tee_sign);
    a.stand.admitted(5).await;
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    unchanged(&a);
    assert_eq!(a.stand.status().await["last_seq"], 1);
    // A greater `critical_at` gives A new keys first (§6.1).
    admit(&a.stand, POLICY_CRITICAL_AT + 1, &measurements()).await;
    assert_eq!(a.stand.bind(&owner).await.0, 200);
    let answer = handoff(&a.stand, &owner, 1, plaintext(b_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    assert_eq!(b.stand.sign(), b_sign);
}

/// T §6.2 steps 2 and 4 and §18 item 12, on B: B refuses an import while it has an operator
/// key (`409 operator_set`), also one bound between the steps, and while it does not seal
/// (`409 unsupported`); a nonce that B did not give, that expired or that was used gives
/// `409 stale_nonce`; keys whose `sign` is not A's attested one, or whose `sign_mark` differs
/// from B's `critical_at`, give `403 peer_rejected`; a ciphertext that does not open or keys of
/// another form give `400 bad_secret`; a body above 2 MiB gives `413 too_large`. Then B keeps
/// its keys, and A, whose secret B refused, answers `502 peer_error` and ends its freeze.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_new_instance_refuses_an_import_that_fails_its_checks() {
    let ca = Arc::new(Ca::new());
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let b_sign = b.stand.sign();
    let a = old_instance(&Disk::new(), &ca, &owner, b.port).await;
    let sign = a.miner_seed();
    let nonce = [0x41; 32];
    let peer = start(&a.stand, &b.stand, nonce).await;
    let aad = [nonce, peer].concat();
    let answer = finish(
        &a.stand,
        &b.stand,
        [0x42; 32],
        &aad,
        keys(&a.stand, &sign, 5),
    );
    refused(answer.await, 409, "stale_nonce");
    let answer = finish(
        &a.stand,
        &b.stand,
        peer,
        &aad,
        keys(&a.stand, &[0x31; 32], 5),
    );
    refused(answer.await, 403, "peer_rejected");
    let answer = finish(&a.stand, &b.stand, peer, &aad, keys(&a.stand, &sign, 5));
    refused(answer.await, 409, "stale_nonce");
    let peer = start(&a.stand, &b.stand, nonce).await;
    let aad = [nonce, peer].concat();
    let answer = finish(&a.stand, &b.stand, peer, &aad, keys(&a.stand, &sign, 4));
    refused(answer.await, 403, "peer_rejected");
    let peer = start(&a.stand, &b.stand, nonce).await;
    let swapped = [peer, nonce].concat();
    let answer = finish(&a.stand, &b.stand, peer, &swapped, keys(&a.stand, &sign, 5));
    refused(answer.await, 400, "bad_secret");
    let peer = start(&a.stand, &b.stand, nonce).await;
    let aad = [nonce, peer].concat();
    refused(
        finish(&a.stand, &b.stand, peer, &aad, b"x".to_vec()).await,
        400,
        "bad_secret",
    );
    let peer = start(&a.stand, &b.stand, nonce).await;
    let expired = Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
    b.stand
        .miner()
        .imports
        .lock()
        .unwrap()
        .get_mut(&peer)
        .unwrap()
        .1 = expired;
    let aad = [nonce, peer].concat();
    let answer = finish(&a.stand, &b.stand, peer, &aad, keys(&a.stand, &sign, 5));
    refused(answer.await, 409, "stale_nonce");
    let large = vec![b' '; (2 << 20) + 1];
    let answer = b
        .stand
        .call("operator", Method::POST, "/v1/import/finish", large);
    refused(answer.await, 413, "too_large");
    assert_eq!(b.stand.sign(), b_sign);
    // A whole handoff to a B whose `critical_at` differs from A's `sign_mark`.
    let marked = instance(&Disk::new(), &TestChip::new(4), &ca, true, &["seller"], 0).await;
    admit(&marked.stand, 6, &measurements()).await;
    let to_marked = old_instance(&Disk::new(), &ca, &owner, marked.port).await;
    let marked_sign = marked.stand.sign();
    let answer = handoff(
        &to_marked.stand,
        &owner,
        2,
        plaintext(marked_sign, &measurements()),
    );
    refused(answer.await, 502, "peer_error");
    assert!(!frozen(&to_marked.stand));
    assert_eq!(marked.stand.sign(), marked_sign);
    // A B that does not seal.
    let chip = TestChip::new(5);
    chip.set(|report| report.refuse_key = true);
    let unsealed = instance(&Disk::new(), &chip, &ca, true, &["seller"], 0).await;
    admit(&unsealed.stand, 5, &measurements()).await;
    assert!(!unsealed.stand.sealed().await);
    let body = start_body(&hex::encode(nonce), a.stand.sign());
    let started = unsealed
        .stand
        .call("operator", Method::POST, "/v1/import/start", body);
    refused(started.await, 409, "unsupported");
    let to_unsealed = old_instance(&Disk::new(), &ca, &owner, unsealed.port).await;
    let unsealed_sign = unsealed.stand.sign();
    let answer = handoff(
        &to_unsealed.stand,
        &owner,
        2,
        plaintext(unsealed_sign, &measurements()),
    );
    refused(answer.await, 502, "peer_error");
    assert!(!frozen(&to_unsealed.stand));
    // An operator key bound between `import/start` and `import/finish`.
    let peer = start(&a.stand, &b.stand, nonce).await;
    assert_eq!(
        b.stand.bind(&SigningKey::from_bytes(&[0x18; 32])).await.0,
        200
    );
    let aad = [nonce, peer].concat();
    let answer = finish(&a.stand, &b.stand, peer, &aad, keys(&a.stand, &sign, 5));
    refused(answer.await, 409, "operator_set");
    assert_eq!(b.stand.sign(), b_sign);
    let body = start_body(&hex::encode(nonce), a.stand.sign());
    let started = b
        .stand
        .call("operator", Method::POST, "/v1/import/start", body);
    refused(started.await, 409, "operator_set");
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    refused(answer.await, 502, "peer_error");
    assert!(!frozen(&a.stand));
    // The same keys, nonces and evidence move to an unbound B.
    let free = instance(&Disk::new(), &TestChip::new(6), &ca, true, &["seller"], 0).await;
    admit(&free.stand, 5, &measurements()).await;
    let peer = start(&a.stand, &free.stand, nonce).await;
    let aad = [nonce, peer].concat();
    let answer = finish(&a.stand, &free.stand, peer, &aad, keys(&a.stand, &sign, 5));
    assert_eq!(answer.await, (200, json_body(json!({}))));
    assert_eq!(free.stand.sign(), a.stand.sign());
}

/// T §6.1, §6.2: an import write that fails again is a machine error: B answers
/// 500, stops sealing and keeps the keys in memory only, and A stays frozen,
/// even after A restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_failed_import_write_keeps_the_old_instance_frozen() {
    let ca = Arc::new(Ca::new());
    let (b_disk, b_chip) = (Disk::new(), TestChip::new(2));
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let b_miner = b.stand.miner();
    let b_disk_handle = b_miner.disk.as_ref().unwrap();
    b_disk_handle.store.lock().await.fail_write_flush_and_erase = true;
    let (sent, finish) = watch::channel(None);
    let observe = move |request: axum::extract::Request, next: axum::middleware::Next| {
        let sent = sent.clone();
        async move {
            let is_finish = request.uri().path() == "/v1/import/finish";
            let response = next.run(request).await;
            if is_finish {
                sent.send_replace(Some(response.status().as_u16()));
            }
            response
        }
    };
    let router = b.stand.key_mark.clone().operator_router();
    let port = serve_peer_router(&b, router.layer(axum::middleware::from_fn(observe))).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, port).await;
    let sign = a.stand.sign();
    let b_sign = b.stand.sign();
    let b_tls = b_miner.tls_identity.spki_sha256();
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements())).await;
    refused(answer, 502, "peer_error");
    assert_eq!(*finish.borrow(), Some(500));
    assert!(!b_disk_handle.sealing());
    assert_eq!(b.stand.sign(), sign, "B holds the keys in memory only");
    assert!(!b.stand.sealed().await);
    drop(b);
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller"], 0).await;
    assert_eq!(b.stand.sign(), sign, "B restores the imported slot");

    let frozen_before_restart = frozen(&a.stand);
    drop(a);
    let found = Store::start(std::slice::from_ref(&a_disk.path), TestChip::new(1));
    let a = instance_found(found, &ca, true, &["seller", "beta"], b.port).await;
    assert_eq!(*a.stand.miner().keys_left(), BTreeSet::from([b_tls]));
    assert!(frozen_before_restart);
    assert!(frozen(&a.stand));
    refused(a.stand.put("seller", b"later").await, 503, "not_ready");
}

/// T §6.1, §6.2: the write of A's freeze and the write of B's import that fail
/// once are tried again, and the handoff completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_writes_that_fail_once_are_tried_again_and_the_handoff_completes() {
    let ca = Arc::new(Ca::new());
    let (b_disk, b_chip) = (Disk::new(), TestChip::new(2));
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
    for stand in [&a.stand, &b.stand] {
        let store = stand.miner().disk.clone().unwrap().store.clone();
        store.lock().await.fail_next_flush = true;
    }
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await, (200, json_body(json!({"seq":2}))));
    assert_eq!(a_disk.seqs(), [None, None]);
    assert_eq!(b.stand.sign(), sign);
    assert!(b.stand.sealed().await);
    drop(b);
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller"], 0).await;
    assert_eq!(b.stand.sign(), sign);
}

/// T §6.2: when B does not answer `import/finish`, B may hold the keys: A answers
/// `502 peer_error`, stays frozen, seals nothing more and keeps both slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_an_unanswered_import_finish_keeps_the_old_instance_frozen() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let slots = a_disk.seqs();
    let b_miner = b.stand.miner();
    // B's write of the keys waits until its server stopped with the request.
    let disk = b_miner.disk.clone().unwrap();
    let store = disk.store.clone().lock_owned().await;
    let plaintext = plaintext(b.stand.sign(), &measurements());
    let answer = handoff(&a.stand, &owner, 2, plaintext);
    let stop = async {
        while !*b_miner.retired.read().unwrap() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        b.serving.send_replace(true);
    };
    tokio::pin!(answer);
    let answer = tokio::select! {
        answer = &mut answer => answer,
        () = stop => answer.await,
    };
    refused(answer, 502, "peer_error");
    drop(store);
    assert!(frozen(&a.stand));
    refused(a.stand.put("seller", b"later").await, 503, "not_ready");
    assert_ne!(a_disk.seqs(), slots, "the marker has been flushed");
}

/// T §6.2: B may hold the keys from the moment `import/finish` leaves A. When the handler of
/// the secret is dropped after B took the keys and before B's answer came, A stays frozen,
/// seals nothing more and keeps both slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_handoff_dropped_before_the_answer_to_import_finish_keeps_the_old_instance_frozen() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, unanswering(&b).await).await;
    let (sign, slots) = (a.stand.sign(), a_disk.seqs());
    let plaintext = plaintext(b.stand.sign(), &measurements());
    let mut answer = Box::pin(handoff(&a.stand, &owner, 2, plaintext));
    taken(&b.stand, sign, &mut answer).await;
    // The connection that brought the secret closes: its handler is dropped.
    drop(answer);
    assert!(frozen(&a.stand));
    refused(a.stand.put("seller", b"later").await, 503, "not_ready");
    assert_ne!(a_disk.seqs(), slots, "the marker has been flushed");
}

/// T §6.2: B can take an unanswered `import/finish` after it issued a nonce for a retry.
/// The retry then gets `409 stale_nonce` and A stays frozen with both slots intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_stale_nonce_from_the_same_peer_keeps_the_old_instance_frozen() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let delayed = Arc::new(Mutex::new(None));
    let (received, mut finish_answer) = watch::channel(None);
    let retry = move |request: axum::extract::Request, next: axum::middleware::Next| {
        let delayed = delayed.clone();
        let received = received.clone();
        async move {
            use axum::body::{to_bytes, Body};
            if request.uri().path() != "/v1/import/finish" {
                return next.run(request).await;
            }
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            let request = axum::http::Request::from_parts(parts, Body::from(body));
            let first = delayed.lock().unwrap().replace(request);
            let Some(first) = first else {
                received.send_replace(None);
                return std::future::pending().await;
            };
            assert_eq!(next.clone().run(first).await.status(), 200);
            let request = delayed.lock().unwrap().take().unwrap();
            let response = next.run(request).await;
            let (parts, body) = response.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            received.send_replace(Some((parts.status.as_u16(), body.to_vec())));
            axum::response::Response::from_parts(parts, Body::from(body))
        }
    };
    let router = b.stand.key_mark.clone().operator_router();
    let port = serve_peer_router(&b, router.layer(axum::middleware::from_fn(retry))).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, port).await;
    let (sign, b_sign, slots) = (a.stand.sign(), b.stand.sign(), a_disk.seqs());
    let mut first = Box::pin(handoff(
        &a.stand,
        &owner,
        2,
        plaintext(b_sign, &measurements()),
    ));
    tokio::select! {
        answer = &mut first => panic!("the first import/finish was answered: {answer:?}"),
        ready = tokio::time::timeout(Duration::from_secs(10), finish_answer.changed()) => ready.unwrap().unwrap(),
    }
    drop(first);
    assert_eq!(b.stand.sign(), b_sign);
    assert!(frozen(&a.stand));
    let answer = handoff(&a.stand, &owner, 3, plaintext(b_sign, &measurements()));
    refused(answer.await, 502, "peer_error");
    refused(finish_answer.borrow().clone().unwrap(), 409, "stale_nonce");
    assert_eq!(b.stand.sign(), sign);
    assert!(frozen(&a.stand));
    refused(a.stand.put("seller", b"later").await, 503, "not_ready");
    assert_ne!(a_disk.seqs(), slots, "the marker has been flushed");
    let restored = Store::start(std::slice::from_ref(&a_disk.path), TestChip::new(1))
        .state
        .unwrap();
    assert_eq!(
        restored.keys_left,
        BTreeSet::from([b.stand.miner().tls_identity.spki_sha256()])
    );
}

/// T §6.2: after B took the keys and its answer was lost, A rejects a handoff to another
/// verified instance C before sending any keys. A stays frozen and C keeps its own keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_handoff_to_another_instance_is_rejected_while_keys_may_have_left() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let c = instance(&Disk::new(), &TestChip::new(3), &ca, true, &["seller"], 0).await;
    admit(&c.stand, 5, &measurements()).await;
    let (to, target) = watch::channel(unanswering(&b).await);
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, relay(target).await).await;
    let (sign, c_sign) = (a.stand.sign(), c.stand.sign());
    let answer = handoff(
        &a.stand,
        &owner,
        2,
        plaintext(b.stand.sign(), &measurements()),
    );
    tokio::pin!(answer);
    taken(&b.stand, sign, &mut answer).await;
    // The connection breaks without B's answer; the next handoff goes to C.
    to.send_replace(c.port);
    refused(answer.await, 502, "peer_error");
    assert!(frozen(&a.stand));
    let slots = a_disk.seqs();
    let answer = handoff(&a.stand, &owner, 3, plaintext(c_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    // C gave a nonce but received no `import/finish`.
    assert_eq!(c.stand.miner().imports.lock().unwrap().len(), 1);
    assert!(frozen(&a.stand));
    refused(a.stand.put("seller", b"later").await, 503, "not_ready");
    assert_eq!((b.stand.sign(), c.stand.sign()), (sign, c_sign));
    assert_eq!(a_disk.seqs(), slots);
}

/// T §6.1 and §6.2 step 4: B answers `413 too_large` to keys that would bring slot 1 past the
/// end of its disk, and keeps its own keys, its state and both slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_new_instance_refuses_keys_that_its_disk_cannot_hold() {
    let ca = Arc::new(Ca::new());
    // Slot 1 holds a sealed state of at most 2048 bytes.
    let b_disk = Disk::sized(SLOT + 84 + 2048);
    let b = instance(&b_disk, &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    assert_eq!(b.stand.put("seller", b"previous").await.0, 200);
    let (old, bytes) = (b.stand.miner(), b_disk.bytes());
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a = old_instance(&Disk::new(), &ca, &owner, b.port).await;
    assert_eq!(a.stand.put("seller", &[7; 2048]).await.0, 200);
    let nonce = [0x41; 32];
    let peer = start(&a.stand, &b.stand, nonce).await;
    let aad = [nonce, peer].concat();
    let keys = keys(&a.stand, &a.miner_seed(), 5);
    refused(
        finish(&a.stand, &b.stand, peer, &aad, keys).await,
        413,
        "too_large",
    );
    assert!(Arc::ptr_eq(&b.stand.miner(), &old));
    assert_eq!(b.stand.state().await, (200, b"previous".to_vec()));
    assert!(b_disk.bytes() == bytes, "both slots are as they were");
}

/// T §6.1 and §6.2 step 4: B measures its whole state with the keys, the entries of its own
/// seller programs included. One byte above 1 MiB gives `413 too_large` and changes nothing;
/// a state of exactly 1 MiB is sealed and restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_new_instance_takes_keys_up_to_a_state_of_one_mib() {
    let ca = Arc::new(Ca::new());
    let (b_disk, b_chip) = (Disk::new(), TestChip::new(2));
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller", "beta"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let a = instance(
        &Disk::new(),
        &TestChip::new(1),
        &ca,
        true,
        &["seller"],
        b.port,
    )
    .await;
    admit(&a.stand, 5, &measurements()).await;
    // What B's second seller program adds to a state with the same items.
    let own = b.stand.len() - a.stand.len();
    assert!(own > 1);
    assert_eq!(b.stand.put("seller", b"previous").await.0, 200);
    let (old, bytes) = (b.stand.miner(), b_disk.bytes());
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(a.stand.bind(&owner).await.0, 200);
    assert_eq!(a.stand.put("seller", b"").await.0, 200);
    let fill = (1 << 20) - own - a.stand.len();
    let (sign, nonce) = (a.stand.sign(), [0x41; 32]);
    for len in [fill + 1, fill] {
        assert_eq!(a.stand.put("seller", &vec![7; len]).await.0, 200);
        let peer = start(&a.stand, &b.stand, nonce).await;
        let aad = [nonce, peer].concat();
        let keys = keys(&a.stand, &a.miner_seed(), 5);
        let answer = finish(&a.stand, &b.stand, peer, &aad, keys).await;
        if len == fill {
            assert_eq!(answer, (200, json_body(json!({}))));
            break;
        }
        refused(answer, 413, "too_large");
        assert!(Arc::ptr_eq(&b.stand.miner(), &old));
        assert_eq!(b.stand.state().await, (200, b"previous".to_vec()));
        assert!(b_disk.bytes() == bytes, "both slots are as they were");
    }
    assert_eq!((b.stand.sign(), b.stand.len()), (sign, 1 << 20));
    drop(b);
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller", "beta"], 0).await;
    assert_eq!((b.stand.sign(), b.stand.len()), (sign, 1 << 20));
}

/// T §6.1, §6.2: A sends no import finish when the write of B's TLS key fails
/// again; that machine error stops A's sealing, and A serves on unsealed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_failed_write_of_the_peer_sends_no_import_finish() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    drop(a);
    let slots = a_disk.seqs();
    // A starts again on its disk, which now takes no write.
    let read_only = std::fs::File::open(&a_disk.path).unwrap();
    let found = Store::open(read_only, TestChip::new(1)).unwrap();
    let a = instance_found(found, &ca, true, &["seller", "beta"], b.port).await;
    admit(&a.stand, 5, &measurements()).await;
    let b_sign = b.stand.sign();
    assert!(a.stand.sealed().await);
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements())).await;
    refused(answer, 500, "internal");
    assert_eq!(b.stand.sign(), b_sign);
    assert_eq!(b.stand.miner().imports.lock().unwrap().len(), 1);
    assert!(!frozen(&a.stand));
    assert!(!a.stand.sealed().await);
    assert_eq!(a_disk.seqs(), slots);
    assert_eq!(a.stand.status().await["last_seq"], 1);
}

/// T §6.2: a definitive refusal of the only attempted export ends the freeze and
/// leaves an empty set on disk before A can serve again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_definitive_refusal_seals_the_state_without_the_peer() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    // B admits A but refuses the transferred keys' older sign_mark.
    admit(&b.stand, 6, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let b_sign = b.stand.sign();
    let previous = a_disk.seqs().into_iter().max().unwrap().unwrap();
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements())).await;
    refused(answer, 502, "peer_error");
    assert_eq!(b.stand.sign(), b_sign);
    assert!(!frozen(&a.stand));
    assert_eq!(
        a_disk.seqs().into_iter().max().unwrap(),
        Some(previous + 2),
        "A seals B before it sends and clears B after the refusal"
    );
    drop(a);
    let a = instance(
        &a_disk,
        &TestChip::new(1),
        &ca,
        true,
        &["seller", "beta"],
        b.port,
    )
    .await;
    assert!(!frozen(&a.stand));
    assert_eq!(a.stand.put("seller", b"later").await.0, 200);
}

/// T §6.2 step 5: A answers the secret 200 and exits only with both slots erased. When the
/// erase fails after B took the keys, A answers `500 internal` without the exit, stays frozen
/// and does not take the secret's `seq`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_failed_erase_after_the_import_is_not_answered_as_a_finished_handoff() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, unanswering(&b).await).await;
    let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
    let mut answer = Box::pin(handoff(
        &a.stand,
        &owner,
        2,
        plaintext(b_sign, &measurements()),
    ));
    taken(&b.stand, sign, &mut answer).await;
    drop(answer);
    drop(a);
    let slots = a_disk.seqs();
    // A restarts with the keys while B already holds them. The retry reaches done,
    // but A's disk now refuses the erase.
    let read_only = std::fs::File::open(&a_disk.path).unwrap();
    let found = Store::open(read_only, TestChip::new(1)).unwrap();
    let a = instance_found(found, &ca, true, &["seller", "beta"], b.port).await;
    admit(&a.stand, 5, &measurements()).await;
    install_opening(&a.stand, &measurements()).await;
    let plaintext = plaintext(b.stand.sign(), &measurements());
    let body = json_body(secret(&a.stand.status().await, &owner, 2, &plaintext));
    let request = axum::http::Request::post("/v1/secrets")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let mut router = a.stand.key_mark.clone().operator_router();
    let response = tower_service::Service::call(&mut router, request)
        .await
        .unwrap();
    assert!(response
        .extensions()
        .get::<crate::handoff::Exit>()
        .is_none());
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX);
    refused((status, body.await.unwrap().to_vec()), 500, "internal");
    assert_eq!(b.stand.sign(), sign);
    assert!(frozen(&a.stand));
    assert_eq!(a_disk.seqs(), slots);
    assert_eq!(a.stand.status().await["last_seq"], 1);
}

/// T §6.2 step 3 and §10.13: A checks B against the body of §10.13 that it holds when the keys
/// would leave. A body without B's release that comes while A waits for its seller program's
/// receipt gives `403 peer_rejected`: nothing moves, and A ends its freeze.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_a_release_dropped_while_the_old_instance_waits_is_not_given_the_keys() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let (b_sign, slots) = (b.stand.sign(), a_disk.seqs());
    let request_id = "11".repeat(16);
    let record = Record {
        tool: Some("seller".to_owned()),
        result: watch::channel(None).1,
        bytes: 0,
        protected: None,
    };
    let miner = a.stand.miner();
    miner
        .records
        .lock()
        .unwrap()
        .entries
        .insert(request_id.clone(), record);
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    tokio::pin!(answer);
    while !frozen(&a.stand) {
        assert!(futures_util::poll!(&mut answer).is_pending());
        tokio::task::yield_now().await;
    }
    // The same `critical_at`, and no release.
    a.stand.admitted(5).await;
    let receipt = format!("/v1/receipts/{request_id}");
    let deleted = a.stand.call("seller", Method::DELETE, &receipt, vec![]);
    assert_eq!(deleted.await.0, 200);
    refused(answer.await, 403, "peer_rejected");
    assert_eq!(b.stand.sign(), b_sign);
    assert_eq!(a_disk.seqs(), slots);
    assert!(!frozen(&a.stand));
}

impl Instance {
    /// The secret of the miner's `sign`.
    fn miner_seed(&self) -> Vec<u8> {
        self.stand.miner().keys.secrets().0.to_vec()
    }
}

/// T §6.2 step 3 and §10.13, on A: a peer release at its observed retirement cutoff, a
/// transfer mark that `sign` predates (a deferred destruction mark does not authorize the
/// transfer) and a transfer mark above `policy_critical_at` answer `403 peer_rejected`; a later
/// body neither lowers the transfer mark nor drops a known cutoff. Nothing moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_old_instance_refuses_a_retired_peer_and_a_transfer_mark_its_key_predates() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let b_sign = b.stand.sign();
    let views: [(u64, Option<u64>, Option<u64>); 3] = [
        (5, Some(now() - 1), None),
        (7, None, Some(5)),
        (POLICY_CRITICAL_AT + 1, None, None),
    ];
    for (transfer, retire_at, later) in views {
        let a_disk = Disk::new();
        let a = old_instance(&a_disk, &ca, &owner, b.port).await;
        admit_view(&a.stand, 5, transfer, retire_at, &measurements()).await;
        let later = later.unwrap_or(transfer);
        admit_view(&a.stand, 5, later, None, &measurements()).await;
        let slots = a_disk.seqs();
        let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
        refused(answer.await, 403, "peer_rejected");
        assert!(!frozen(&a.stand));
        assert_eq!(a_disk.seqs(), slots);
        assert_eq!(b.stand.sign(), b_sign);
    }
    // The same B takes the keys of an A with a current view.
    let a = old_instance(&Disk::new(), &ca, &owner, b.port).await;
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await, (200, json_body(json!({"seq":2}))));
    assert_eq!(b.stand.sign(), a.stand.sign());
}

/// T §6.2 steps 2 to 4, on B: keys whose `sign_mark` predates B's transfer mark answer
/// `403 peer_rejected` at `import/finish`; the shared release at its observed cutoff fails B's
/// own appraisal at `import/start`, `403 peer_rejected`; B keeps its keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_new_instance_refuses_a_retired_peer_and_a_transfer_mark_the_keys_predate() {
    let ca = Arc::new(Ca::new());
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a = old_instance(&Disk::new(), &ca, &owner, 0).await;
    let sign = a.miner_seed();
    for (transfer, retire_at) in [(7, None), (5, Some(now() - 1))] {
        let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
        admit_view(&b.stand, 5, transfer, retire_at, &measurements()).await;
        let b_sign = b.stand.sign();
        let nonce = [0x41; 32];
        if retire_at.is_some() {
            // B's own release is retired: B refuses at its own appraisal (step 2).
            let body = start_body(&hex::encode(nonce), a.stand.sign());
            let started = b
                .stand
                .call("operator", Method::POST, "/v1/import/start", body);
            refused(started.await, 403, "peer_rejected");
            assert_eq!(b.stand.sign(), b_sign);
            continue;
        }
        let peer = start(&a.stand, &b.stand, nonce).await;
        let aad = [nonce, peer].concat();
        let answer = finish(&a.stand, &b.stand, peer, &aad, keys(&a.stand, &sign, 5));
        refused(answer.await, 403, "peer_rejected");
        assert_eq!(b.stand.sign(), b_sign);
    }
}

/// T §6.2 step 3 and §14 step 3: A accepts `done` only from a B that holds A's owner binding.
/// A B that imported A's `sign` under another owner's binding does not end A's handoff, and A
/// keeps its slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_old_instance_accepts_done_only_with_its_own_owner_binding() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let other = old_instance(&Disk::new(), &ca, &SigningKey::from_bytes(&[0x18; 32]), 0).await;
    let sign = a.miner_seed();
    let nonce = [0x41; 32];
    let peer = start(&a.stand, &b.stand, nonce).await;
    let aad = [nonce, peer].concat();
    let answer = finish(&a.stand, &b.stand, peer, &aad, keys(&other.stand, &sign, 5));
    assert_eq!(answer.await, (200, json_body(json!({}))));
    assert_eq!(b.stand.sign(), a.stand.sign());
    let slots = a_disk.seqs();
    let answer = handoff(
        &a.stand,
        &owner,
        2,
        plaintext(a.stand.sign(), &measurements()),
    );
    refused(answer.await, 403, "peer_rejected");
    assert_eq!(a_disk.seqs(), slots);
    assert!(!frozen(&a.stand));
}

/// T §10.13 and §18 item 12: a body with a lower policy mark answers 200 and changes nothing;
/// it neither lowers a mark nor brings back a release that a newer body no longer lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_a_stale_view_answers_200_and_renews_no_permission() {
    let ca = Arc::new(Ca::new());
    let a = instance(&Disk::new(), &TestChip::new(1), &ca, true, &["seller"], 0).await;
    admit_view(&a.stand, 5, 7, None, &measurements()).await;
    let current = json!({"releases":[],"critical_at":5,"transfer_critical_at":7});
    let answer = view(&a.stand, current, now(), now() + 3600, SELECTION);
    assert_eq!(answer.await.0, 200);
    admit_view(&a.stand, 5, 5, None, &measurements()).await;
    let miner = a.stand.miner();
    let admitted = miner.admitted.lock().unwrap();
    let admitted = admitted.as_ref().unwrap();
    assert_eq!(
        (admitted.critical_at, admitted.transfer_critical_at),
        (5, 7)
    );
    assert!(admitted.releases.is_empty());
}

/// T §6.2 "own and peer unretired release": A establishes its own release from its own fresh
/// report; a release that A's view does not list is refused with `403 peer_rejected`, also
/// when B would accept it. Nothing moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_old_instance_refuses_its_own_release_missing_from_its_view() {
    let ca = Arc::new(Ca::new());
    let own: Value = serde_json::from_slice(&measurements()).unwrap();
    let own = serde_json::to_vec_pretty(&own).unwrap();
    assert_ne!(own, measurements());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    let releases = [measurements(), own.clone()].map(|bytes| {
        json!({"release_id":hex::encode(RELEASE),
            "measurements_sha256":hex::encode(Sha256::digest(bytes)),"retire_at":null})
    });
    let body = json!({"releases":releases,"critical_at":5,"transfer_critical_at":5});
    let answer = view(&b.stand, body, now(), now() + 3600, SELECTION);
    assert_eq!(answer.await.0, 200);
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let b_sign = b.stand.sign();
    install_opening(&a.stand, &own).await;
    let slots = a_disk.seqs();
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    assert!(!frozen(&a.stand));
    assert_eq!(a_disk.seqs(), slots);
    assert_eq!(b.stand.sign(), b_sign);
}

/// T §6.2 step 3, §10.13: A appraises its own fresh report only with the local opening the
/// seller installed: without one, or with one of another release, A refuses `403
/// peer_rejected` before any freeze. A malformed opening is `400 malformed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_old_instance_appraises_itself_only_with_the_installed_local_opening() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = instance(&a_disk, &TestChip::new(1), &ca, true, &["seller"], b.port).await;
    admit(&a.stand, 5, &measurements()).await;
    assert_eq!(a.stand.bind(&owner).await.0, 200);
    let b_sign = b.stand.sign();
    let slots = a_disk.seqs();
    let answer = handoff_as_is(&a.stand, &owner, 1, plaintext(b_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    assert!(!frozen(&a.stand));
    assert_eq!(a_disk.seqs(), slots);
    for bad in [
        json!({"local_release":"ab","measurements":"","collateral":""}),
        json!({"local_release":hex::encode(RELEASE),"measurements":"not base64",
            "collateral":BASE64.encode(collateral())}),
    ] {
        let answer = a
            .stand
            .call("seller", Method::PUT, "/v1/tool/admitted", json_body(bad));
        refused(answer.await, 400, "malformed");
    }
    // A refused update withdrew the view (section 10.13); a new one is needed.
    admit(&a.stand, 5, &measurements()).await;
    let mut other = local_opening(&measurements());
    other["local_release"] = json!(hex::encode([0xcd; 32]));
    let installed = a
        .stand
        .call("seller", Method::PUT, "/v1/tool/admitted", json_body(other));
    assert_eq!(installed.await.0, 200);
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    assert!(!frozen(&a.stand));
    assert_eq!(a_disk.seqs(), slots);
    assert_eq!(b.stand.sign(), b_sign);
    // The installed opening of the running release moves the keys.
    install_opening(&a.stand, &measurements()).await;
    let answer = handoff(&a.stand, &owner, 3, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await.0, 200);
    assert_ne!(b.stand.sign(), b_sign);
}

/// T §6.2 step 2: unbound B verifies its own fresh report against the public opening in
/// `import/start`; a start without it is `400 malformed`, and one whose measurements are not
/// in B's view gives no nonce: `403 peer_rejected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_the_new_instance_appraises_itself_with_the_opening_of_import_start() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let a_sign = [0x51; 32];
    let call = |body: Value| {
        b.stand.call(
            "operator",
            Method::POST,
            "/v1/import/start",
            json_body(body),
        )
    };
    let answer = call(json!({"nonce":"52".repeat(32),"sign":hex::encode(a_sign)}));
    refused(answer.await, 400, "malformed");
    let mut other: Value = serde_json::from_slice(&measurements()).unwrap();
    other["os_images"] = json!([]);
    let other = serde_json::to_vec_pretty(&other).unwrap();
    let answer = call(json!({"nonce":"52".repeat(32),"sign":hex::encode(a_sign),
        "measurements":BASE64.encode(other),"collateral":BASE64.encode(collateral())}));
    refused(answer.await, 403, "peer_rejected");
    assert!(b.stand.miner().imports.lock().unwrap().is_empty());
    let answer = b.stand.call(
        "operator",
        Method::POST,
        "/v1/import/start",
        start_body(&"52".repeat(32), a_sign),
    );
    assert_eq!(answer.await.0, 200);
    assert_eq!(b.stand.miner().imports.lock().unwrap().len(), 1);
}

/// The body of §10.13 that admits the release that every instance runs.
fn release_body() -> Value {
    let release = json!({"release_id":hex::encode(RELEASE),
        "measurements_sha256":hex::encode(Sha256::digest(measurements())),"retire_at":null});
    json!({"releases":[release],"critical_at":5,"transfer_critical_at":5})
}

/// T §10.13: a view at its exclusive `valid_until`, a refused update and a later view with an
/// older chain time that would extend the end permit no handoff: `403 peer_rejected`, and
/// nothing moves. A current view permits it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_an_expired_refused_or_older_view_permits_no_handoff() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let b_sign = b.stand.sign();
    for case in ["expired", "refused", "older"] {
        let a_disk = Disk::new();
        let a = old_instance(&a_disk, &ca, &owner, b.port).await;
        let at = now() + 10;
        match case {
            "expired" => {
                assert_eq!(
                    view(&a.stand, release_body(), at, at, SELECTION).await.0,
                    200
                );
            }
            "refused" => {
                let mut body = release_body();
                body["chain_time"] = json!(at);
                body["valid_until"] = json!(at + 3600);
                body["policy_selection"] = json!("zz");
                let answer =
                    a.stand
                        .call("seller", Method::PUT, "/v1/tool/admitted", json_body(body));
                refused(answer.await, 400, "malformed");
            }
            _ => {
                assert_eq!(
                    view(&a.stand, release_body(), at, at, SELECTION).await.0,
                    200
                );
                let older = view(&a.stand, release_body(), at - 5, at + 3600, SELECTION);
                assert_eq!(older.await.0, 200);
            }
        }
        let slots = a_disk.seqs();
        let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
        refused(answer.await, 403, "peer_rejected");
        assert!(!frozen(&a.stand), "{case}");
        assert_eq!(a_disk.seqs(), slots, "{case}");
        assert_eq!(b.stand.sign(), b_sign, "{case}");
    }
    let a = old_instance(&Disk::new(), &ca, &owner, b.port).await;
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await, (200, json_body(json!({"seq":2}))));
}

/// T §10.13 and §18 item 12: a view with the same chain time and a distinct selection is not
/// the same view: it replaces an expired one and permits the handoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_a_same_second_distinct_selection_is_a_new_view() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a = old_instance(&Disk::new(), &ca, &owner, b.port).await;
    let at = now() + 10;
    assert_eq!(
        view(&a.stand, release_body(), at, at, SELECTION).await.0,
        200
    );
    let other = [0x77; 32];
    assert_eq!(
        view(&a.stand, release_body(), at, at + 3600, other).await.0,
        200
    );
    let answer = handoff(
        &a.stand,
        &owner,
        2,
        plaintext(b.stand.sign(), &measurements()),
    );
    assert_eq!(answer.await, (200, json_body(json!({"seq":2}))));
}

/// T §6.2 step 3: for `done` A reads B's status on a connection to the same B and requires its
/// exact signed owner binding. A B that holds A's `sign` under another binding of the same
/// owner key does not end A's handoff, and A keeps its slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_done_requires_the_exact_owner_binding_not_only_the_operator() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let other = old_instance(&Disk::new(), &ca, &owner, 0).await;
    let sign = a.miner_seed();
    let nonce = [0x41; 32];
    let peer = start(&a.stand, &b.stand, nonce).await;
    let aad = [nonce, peer].concat();
    let answer = finish(&a.stand, &b.stand, peer, &aad, keys(&other.stand, &sign, 5));
    assert_eq!(answer.await, (200, json_body(json!({}))));
    assert_eq!(b.stand.sign(), a.stand.sign());
    assert_eq!(
        b.stand.status().await["operator"],
        a.stand.status().await["operator"]
    );
    let slots = a_disk.seqs();
    let answer = handoff(
        &a.stand,
        &owner,
        2,
        plaintext(a.stand.sign(), &measurements()),
    );
    refused(answer.await, 403, "peer_rejected");
    assert_eq!(a_disk.seqs(), slots);
    assert!(!frozen(&a.stand));
}

/// T §6.2 step 5 and §18 item 12: power lost after A erased its older slot restores A frozen
/// with the keys, and the retry ends with `done`; power lost after both slots were erased starts
/// A fresh with new keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_2_power_loss_after_erasing_each_slot() {
    let ca = Arc::new(Ca::new());
    let (b_disk, b_chip) = (Disk::new(), TestChip::new(2));
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller", "beta"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, unanswering(&b).await).await;
    let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
    let mut answer = Box::pin(handoff(
        &a.stand,
        &owner,
        2,
        plaintext(b_sign, &measurements()),
    ));
    taken(&b.stand, sign, &mut answer).await;
    drop(answer);
    drop((a, b));
    let erase = |seq: Option<u64>| {
        let index = a_disk.seqs().iter().position(|slot| *slot == seq).unwrap();
        let mut bytes = a_disk.bytes();
        bytes[index * SLOT..(index + 1) * SLOT].fill(0);
        a_disk.restore(&bytes);
    };
    let [first, second] = a_disk.seqs();
    let (older, latest) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    // The older slot is erased first; the power fails before the latest one.
    erase(older);
    let saved = a_disk.bytes();
    let a = instance(
        &a_disk,
        &TestChip::new(1),
        &ca,
        true,
        &["seller", "beta"],
        0,
    )
    .await;
    assert_eq!(a.stand.sign(), sign);
    assert!(frozen(&a.stand));
    drop(a);
    a_disk.restore(&saved);
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller", "beta"], 0).await;
    let a = instance(
        &a_disk,
        &TestChip::new(1),
        &ca,
        true,
        &["seller", "beta"],
        b.port,
    )
    .await;
    admit(&b.stand, 5, &measurements()).await;
    admit(&a.stand, 5, &measurements()).await;
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await, (200, json_body(json!({"seq":2}))));
    assert_eq!(a_disk.seqs(), [None, None]);
    drop(a);
    // The power fails after both slots were erased: A starts fresh.
    a_disk.restore(&saved);
    erase(latest);
    let a = instance(
        &a_disk,
        &TestChip::new(1),
        &ca,
        true,
        &["seller", "beta"],
        0,
    )
    .await;
    admit(&a.stand, 5, &measurements()).await;
    assert_ne!(a.stand.sign(), sign);
    assert!(!frozen(&a.stand));
}

/// T §6.2 step 5 (TM-24), the second erase boundary: A erased and flushed its older slot, and
/// every later write to its disk then fails before it is written, so the erase of the frozen
/// slot fails. A answers `500 internal` without the exit, stays frozen with the keys, keeps the
/// frozen slot and does not take the secret's `seq`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tm24_a_failed_erase_of_the_frozen_slot_is_not_answered_as_a_finished_handoff() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let (sign, b_sign) = (a.stand.sign(), b.stand.sign());
    let path = std::fs::canonicalize(&a_disk.path).unwrap();
    let read_only = std::fs::File::open(&path).unwrap();
    let store = a.stand.miner().disk.clone().unwrap().store.clone();
    let (steps, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let mut erasing = false;
    store.lock().await.observe = Some(Box::new(move |step| {
        let _ = steps.send(step);
        if erasing && matches!(step, Step::Flush(_)) {
            // The older slot's erase is flushed: from now on each descriptor of A's disk is
            // read-only, so the next write fails before it reaches the disk.
            for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
                let target = std::fs::read_link(entry.path());
                let fd = entry.file_name().to_str().unwrap().parse::<i32>().unwrap();
                if target.is_ok_and(|target| target == path) {
                    let source = std::os::fd::AsRawFd::as_raw_fd(&read_only);
                    assert!(fd == source || unsafe { libc::dup2(source, fd) } == fd);
                }
            }
        }
        erasing = matches!(step, Step::Erase(_));
    }));
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements())).await;
    refused(answer, 500, "internal");
    let mut observed = Vec::new();
    while let Ok(step) = seen.try_recv() {
        observed.push(step);
    }
    let first = observed
        .iter()
        .position(|step| matches!(step, Step::Erase(_)))
        .unwrap();
    let older = match observed[first] {
        Step::Erase(index) => index,
        _ => unreachable!(),
    };
    assert_eq!(observed[first..], [Step::Erase(older), Step::Flush(older)]);
    let seqs = a_disk.seqs();
    assert!(seqs[older].is_none(), "{seqs:?}");
    assert!(seqs[1 - older].is_some(), "the frozen slot stays: {seqs:?}");
    assert_eq!(b.stand.sign(), sign);
    assert_eq!(a.stand.sign(), sign);
    assert!(frozen(&a.stand));
    assert_eq!(a.stand.status().await["last_seq"], 1);
}

/// T §10.13: `valid_until` `null` is no finite cutoff. A transfer phase needs a view accepted
/// after it began, on each side: A waits for its own before the export decision, B for its own
/// before it answers `import/start` and so before the commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_each_transfer_phase_waits_for_a_view_after_it_began() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a = old_instance(&Disk::new(), &ca, &owner, b.port).await;
    a.refresh.send_replace(false);
    b.refresh.send_replace(false);
    let mut body = release_body();
    body["chain_time"] = json!(now());
    body["valid_until"] = Value::Null;
    body["policy_selection"] = json!(hex::encode(SELECTION));
    assert_eq!(put(&a.stand, &body).await.0, 200);
    assert_eq!(put(&b.stand, &body).await.0, 200);
    assert_eq!(
        a.stand
            .miner()
            .admitted
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .valid_until,
        None
    );
    let (b_sign, sign) = (b.stand.sign(), a.stand.sign());
    let status = a.stand.status().await;
    let secret = json_body(secret(
        &status,
        &owner,
        2,
        &plaintext(b_sign, &measurements()),
    ));
    let key_mark = a.stand.key_mark.clone();
    let answer = tokio::spawn(async move {
        let mut router = key_mark.operator_router();
        let request = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/v1/secrets")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(secret))
            .unwrap();
        let response = tower_service::Service::call(&mut router, request)
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX);
        (status, body.await.unwrap().to_vec())
    });
    while !frozen(&a.stand) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !answer.is_finished(),
        "A waits for a view after its export began"
    );
    // A view of A's chain observation lets A go on to B, which waits for its own.
    assert_eq!(put(&a.stand, &body).await.0, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !answer.is_finished(),
        "B waits for a view after its import began"
    );
    assert_eq!(b.stand.sign(), b_sign);
    assert_eq!(put(&b.stand, &body).await.0, 200);
    assert_eq!(answer.await.unwrap(), (200, json_body(json!({"seq":2}))));
    assert_eq!(b.stand.sign(), sign);
}

/// T §10.13: during A's export phase a cleared authority (`{"release_view":null}`, a failed
/// P13 observation) and a stale view renew nothing, and A keeps waiting; a view whose own
/// release has reached its actual retirement then refuses the export. Nothing moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_a_cleared_stale_or_retired_view_withholds_the_export() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    a.refresh.send_replace(false);
    let at = now() + 10;
    assert_eq!(
        view(&a.stand, release_body(), at, at + 3600, SELECTION)
            .await
            .0,
        200
    );
    let (b_sign, slots) = (b.stand.sign(), a_disk.seqs());
    let status = a.stand.status().await;
    let secret = json_body(secret(
        &status,
        &owner,
        2,
        &plaintext(b_sign, &measurements()),
    ));
    let key_mark = a.stand.key_mark.clone();
    let answer = tokio::spawn(async move {
        let mut router = key_mark.operator_router();
        let request = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/v1/secrets")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(secret))
            .unwrap();
        let response = tower_service::Service::call(&mut router, request)
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX);
        (status, body.await.unwrap().to_vec())
    });
    while !frozen(&a.stand) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let clear = json_body(json!({"release_view":null}));
    let cleared = a
        .stand
        .call("seller", Method::PUT, "/v1/tool/admitted", clear);
    assert_eq!(cleared.await.0, 200);
    let stale = view(&a.stand, release_body(), at - 5, at + 3600, SELECTION);
    assert_eq!(stale.await.0, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!answer.is_finished(), "neither renews the authority");
    let mut retired = release_body();
    retired["releases"][0]["retire_at"] = json!(at);
    assert_eq!(
        view(&a.stand, retired, at, at + 3600, SELECTION).await.0,
        200
    );
    refused(answer.await.unwrap(), 403, "peer_rejected");
    assert_eq!(a_disk.seqs(), slots);
    assert_eq!(b.stand.sign(), b_sign);
}

/// T §10.13: `{"release_view":null}` withdraws only the transfer authority: the destruction
/// mark, the transfer mark and the remembered cutoffs stay, a handoff is refused until a new
/// view, and native u64 cutoffs above 2^53 - 1 keep their exact values.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_13_clearing_keeps_the_marks_and_cutoffs_and_cutoffs_are_exact() {
    let ca = Arc::new(Ca::new());
    let b = instance(&Disk::new(), &TestChip::new(2), &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a = old_instance(&Disk::new(), &ca, &owner, b.port).await;
    a.refresh.send_replace(false);
    let big = (1u64 << 53) + 1;
    let mut body = release_body();
    body["releases"][0]["retire_at"] = json!(big);
    let at = now() + 10;
    assert_eq!(view(&a.stand, body, at, big + 2, SELECTION).await.0, 200);
    let read = |stand: &Stand| {
        let miner = stand.miner();
        let admitted = miner.admitted.lock().unwrap();
        let view = admitted.as_ref().unwrap();
        (
            view.critical_at,
            view.transfer_critical_at,
            view.releases[0].retire_at,
            view.valid_until,
        )
    };
    assert_eq!(read(&a.stand), (5, 5, Some(big), Some(big + 2)));
    let clear = json_body(json!({"release_view":null}));
    let cleared = a
        .stand
        .call("seller", Method::PUT, "/v1/tool/admitted", clear);
    assert_eq!(cleared.await.0, 200);
    assert_eq!(read(&a.stand), (5, 5, Some(big), Some(big + 2)));
    let b_sign = b.stand.sign();
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    refused(answer.await, 403, "peer_rejected");
    a.refresh.send_replace(true);
    assert_eq!(
        view(&a.stand, release_body(), at, big + 2, SELECTION)
            .await
            .0,
        200
    );
    let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements()));
    assert_eq!(answer.await, (200, json_body(json!({"seq":2}))));
}

/// `PUT /v1/tool/admitted` of exactly `body`.
async fn put(stand: &Stand, body: &Value) -> Answer {
    stand
        .call(
            "seller",
            Method::PUT,
            "/v1/tool/admitted",
            json_body(body.clone()),
        )
        .await
}

/// T §6.2 step 5 (TM-24): after the commit A erases and flushes its older slot first while its
/// latest slot, the durable frozen state, still opens; it erases and flushes that slot last,
/// answers only after that flush returned, and writes no slot afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tm24_the_old_instance_erases_the_older_slot_first_and_the_frozen_slot_last() {
    let ca = Arc::new(Ca::new());
    let (b_disk, b_chip) = (Disk::new(), TestChip::new(2));
    let b = instance(&b_disk, &b_chip, &ca, true, &["seller"], 0).await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let a_disk = Disk::new();
    let a = old_instance(&a_disk, &ca, &owner, b.port).await;
    let b_sign = b.stand.sign();
    let store = a.stand.miner().disk.clone().unwrap().store.clone();
    let (steps, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let (permit, gate) = std::sync::mpsc::channel::<()>();
    let mut erasing = false;
    store.lock().await.observe = Some(Box::new(move |step| {
        erasing |= matches!(step, Step::Erase(_));
        let _ = steps.send(step);
        if erasing && matches!(step, Step::Flush(_)) {
            let _ = gate.recv();
        }
    }));
    let answered = AtomicBool::new(false);
    let handed = async {
        let answer = handoff(&a.stand, &owner, 2, plaintext(b_sign, &measurements())).await;
        answered.store(true, Ordering::SeqCst);
        answer
    };
    let check = async {
        let (mut steps, mut latest, mut erased) = (Vec::new(), None, 0);
        while erased < 2 {
            let step = seen.recv().await.unwrap();
            let after_erase = matches!(steps.last(), Some(Step::Erase(_)));
            steps.push(step);
            match step {
                Step::Write(index) if erased == 0 => latest = Some(index),
                Step::Erase(index) if erased == 0 => {
                    let latest = latest.expect("the freeze is written before the erase");
                    assert_ne!(index, latest, "the frozen slot is erased last");
                    let seqs = a_disk.seqs();
                    assert!(seqs[index].is_none(), "{seqs:?}");
                    assert!(seqs[latest].is_some(), "the frozen slot stays: {seqs:?}");
                }
                Step::Flush(_) if after_erase => {
                    settle().await;
                    assert!(
                        !answered.load(Ordering::SeqCst),
                        "answered before the erase was flushed"
                    );
                    erased += 1;
                    permit.send(()).unwrap();
                }
                _ => {}
            }
        }
        (steps, latest.unwrap())
    };
    let (answer, (steps, latest)) = tokio::join!(handed, check);
    assert_eq!(answer, (200, json_body(json!({"seq":2}))));
    let first = steps
        .iter()
        .position(|step| matches!(step, Step::Erase(_)))
        .unwrap();
    let older = 1 - latest;
    assert_eq!(
        steps[first..],
        [
            Step::Erase(older),
            Step::Flush(older),
            Step::Erase(latest),
            Step::Flush(latest)
        ]
    );
    settle().await;
    assert!(
        seen.try_recv().is_err(),
        "no slot is written after the erase"
    );
    assert_eq!(a_disk.seqs(), [None, None]);
}
