//! Paired runs of two whole inference leases with different private work: what every observer
//! other than the customer gets, over the seven channels of the public plan (Security Protocol S1;
//! test canon SEC-09, SSSC-12, FR-08; Acceptance §9).
//!
//! Between the runs only fresh random values may differ, for every observer: a string of 64 or
//! more digits is compared by its length.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Who sees something of a lease besides the customer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Observer {
    /// Another connection, and one that repeats the customer's requests without its rights.
    Stranger,
    /// The connection of the parent that assigned the daughter.
    Parent,
    /// The chain outside the lease: what it is asked and sent.
    Chain,
    /// Whoever reads the evidence of the delivery and of the live Session.
    Auditor,
    /// The host: the files of the lease on its disk.
    Host,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Channel {
    Records,
    Transactions,
    Proofs,
    Replies,
    Endpoints,
    Diagnostics,
    Metadata,
}

/// What a run may show in each channel: the names of the facts.
type Plan = BTreeMap<Channel, &'static [&'static str]>;

/// SEC-09: the public plan, frozen before either run.
const PLAN: [(Channel, &[&str]); 7] = [
    (Channel::Records, &["length", "record"]),
    (
        Channel::Transactions,
        &["asked", "destination", "length", "method", "value"],
    ),
    (Channel::Proofs, &["length", "opening"]),
    (Channel::Replies, &["answer", "length", "status"]),
    (Channel::Endpoints, &["connection", "path"]),
    (Channel::Diagnostics, &["error", "file", "size"]),
    (Channel::Metadata, &["header", "time"]),
];

type Fact = (&'static str, String);

#[derive(Clone, Debug, PartialEq)]
struct Seen {
    observer: Observer,
    channel: Channel,
    facts: Vec<Fact>,
}

/// One run: the plan it was recorded under, everything seen in order, and its unmasked bytes.
#[derive(Clone)]
struct Run {
    plan: Plan,
    seen: Vec<Seen>,
    raw: Vec<Vec<u8>>,
    private: Vec<&'static str>,
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Same,
    Different,
    /// The plans differ, so the runs say nothing about each other.
    Incomparable,
}

/// `text` with every run of 64 or more hexadecimal digits replaced by its length.
fn masked(text: &str) -> String {
    let mut out = String::new();
    let mut digits = String::new();
    for c in text.chars().chain(['\0']) {
        if c.is_ascii_hexdigit() {
            digits.push(c);
            continue;
        }
        match digits.len() {
            n if n >= 64 => out.push_str(&format!("<{n}>")),
            _ => out.push_str(&digits),
        }
        digits.clear();
        out.push(c);
    }
    out.pop();
    out
}

impl Run {
    fn see(&mut self, observer: Observer, channel: Channel, facts: Vec<Fact>) {
        let facts = facts.into_iter().map(|(n, v)| (n, masked(&v))).collect();
        self.seen.push(Seen {
            observer,
            channel,
            facts,
        });
    }

    /// Everything `observer` saw in `channel`, in its order.
    fn view(&self, observer: Observer, channel: Channel) -> Vec<&Seen> {
        let mut seen: Vec<_> = self.seen.iter().collect();
        seen.retain(|s| (s.observer, s.channel) == (observer, channel));
        seen
    }

    /// Whether the run shows only facts of its plan and nothing private or its digest.
    fn clean(&self) -> bool {
        let planned = |s: &Seen| {
            let names = self.plan.get(&s.channel);
            names.is_some_and(|names| s.facts.iter().all(|(name, _)| names.contains(name)))
        };
        let holds = |bytes: &[u8]| {
            let text = String::from_utf8_lossy(bytes);
            self.private.iter().any(|secret| {
                let digests = [
                    sha256(secret.as_bytes()),
                    sandbox_records::crypto::blake3(secret.as_bytes()),
                ];
                text.contains(secret)
                    || digests.iter().any(|digest| {
                        text.contains(&hex(digest)) || bytes.windows(32).any(|w| w == digest)
                    })
            })
        };
        self.seen.iter().all(planned) && !self.raw.iter().any(|bytes| holds(bytes))
    }
}

const OBSERVERS: [Observer; 5] = [
    Observer::Stranger,
    Observer::Parent,
    Observer::Chain,
    Observer::Auditor,
    Observer::Host,
];

/// The observers whose view of a channel differs between the runs.
fn differing(one: &Run, two: &Run) -> Vec<(Observer, Channel)> {
    let mut found = Vec::new();
    for observer in OBSERVERS {
        for (channel, _) in PLAN {
            if one.view(observer, channel) != two.view(observer, channel) {
                found.push((observer, channel));
            }
        }
    }
    found
}

fn compare(one: &Run, two: &Run) -> Verdict {
    if one.plan != two.plan {
        return Verdict::Incomparable;
    }
    match differing(one, two).is_empty() && one.clean() && two.clean() {
        true => Verdict::Same,
        false => Verdict::Different,
    }
}

/// What the chain of a run was asked and sent.
#[derive(Default)]
struct Log {
    /// Every read and send of the lease itself.
    calls: Mutex<Vec<Vec<Fact>>>,
    /// What the running test buyer reads in the background, however often.
    reads: Mutex<BTreeSet<String>>,
    /// The market that it reads, and that it ordered a deal there.
    market: Vec<tee_seller::Event>,
    ordered: Notify,
}

/// The chain that a daughter asks and sends to: [`TestChain`], which records both.
struct Watched {
    inner: Arc<TestChain>,
    log: Arc<Log>,
    disk: std::path::PathBuf,
}

impl Log {
    fn asked(&self, what: &str, of: &[u8]) {
        let call = vec![("asked", format!("{what} {}", hex(of)))];
        self.calls.lock().unwrap().push(call);
    }
    fn sent(&self, method: &str, to: &[u8], value: u128, length: usize) {
        self.calls.lock().unwrap().push(vec![
            ("method", method.to_owned()),
            ("destination", hex(to)),
            ("value", value.to_string()),
            ("length", length.to_string()),
        ]);
    }
}

#[async_trait]
impl Chain for Watched {
    async fn pending_order(&self, lease: &A64) -> Option<PendingOrder> {
        self.log.asked("pending order", lease);
        self.inner.pending_order(lease).await
    }
    async fn parent(&self, seller_wallet: &A64) -> Option<Parent> {
        self.log.asked("parent", seller_wallet);
        self.inner.parent(seller_wallet).await
    }
    async fn delivery(&self, lease: &A64) -> Option<CommittedDelivery> {
        self.log.asked("delivery", lease);
        self.inner.delivery(lease).await
    }
    async fn buyer_authorized(
        &self,
        payer: A64,
        lease: A64,
        identity: sandbox_records::BuyerWalletIdentity,
    ) -> bool {
        self.log.asked("wallet authority", &identity.wallet_id());
        self.inner.buyer_authorized(payer, lease, identity).await
    }
    async fn buyer_wallet_init(
        &self,
        payer: A64,
        lease: A64,
        proof: sandbox_records::BuyerWalletIdentity,
        key: &[u8; 32],
    ) -> Option<Checkpoint> {
        self.log.asked("wallet init", key);
        self.inner.buyer_wallet_init(payer, lease, proof, key).await
    }
    async fn init_buyer_wallet(&self, _payer: A64, _nonce: [u8; 32], key: &SigningKey) -> Outcome {
        let public = key.verifying_key().to_bytes();
        self.log.sent("init", &BUYER_WALLET, 0, public.len());
        Outcome::Accepted
    }
    fn buyer_wallet(&self, id: &[u8; 32]) -> Option<A64> {
        self.inner.buyer_wallet(id)
    }
    async fn start_test_buyer(
        &self,
        wallet_id: [u8; 32],
        seed: &[u8; 32],
        policy: InferencePolicy,
        gate: Arc<sandbox_supervisor::test_buyer::Gate>,
    ) -> Option<sandbox_supervisor::test_buyer::TestBuyer> {
        use sandbox_supervisor::test_buyer::{Native, PolicyWallet, TestBuyer};
        let key = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        self.log
            .asked("test buyer", &[key, policy.sha256()].concat());
        let native: Arc<dyn Native> = Arc::new(BuyerWallet(self.log.clone()));
        let funds = Arc::new(Unlimited);
        let wallet = PolicyWallet::new(native.clone(), &policy, funds, gate.clone());
        let fees = tee_seller::Fees {
            rent_per_day: 86_400,
            payout: 3,
            invoice_report: 0,
            work: 4,
            deploy: 11,
        };
        let buyer = tee_buyer::Buyer::start(
            Arc::new(wallet),
            tee_seller::k1::wallet(
                &tee_seller::k1::PackageIds::fresh([7; 352]),
                &[8; 32],
                &wallet_id,
            ),
            [6; 64],
            tee_seller::k1::PackageIds::fresh([7; 352]),
            [8; 32],
            fees,
            self.disk.clone(),
        )
        .await;
        Some(TestBuyer::new(buyer, policy, gate, native))
    }
}

/// The inference wallet of the daughter's test buyer.
struct BuyerWallet(Arc<Log>);

#[async_trait]
impl tee_buyer::Wallet for BuyerWallet {
    async fn deploy(&self) {
        self.0.sent("deploy", &BUYER_WALLET, 0, 0);
    }
    async fn send(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
    ) -> tee_buyer::Sent {
        self.0.sent(method, &to, value, fields.len());
        if method == "market.order" {
            self.0.ordered.notify_one();
        }
        tee_buyer::Sent::Unknown(Some(1))
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        let read = format!("balance {}", hex(&account));
        self.0.reads.lock().unwrap().insert(read);
        None
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        let read = format!("account {}", hex(&account));
        self.0.reads.lock().unwrap().insert(read);
        None
    }
    async fn events(&self) -> (Vec<tee_seller::Event>, u64) {
        self.0.reads.lock().unwrap().insert("events".into());
        (self.0.market.clone(), 1)
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, account: [u8; 64]) {
        let read = format!("follow {}", hex(&account));
        self.0.reads.lock().unwrap().insert(read);
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        let read = format!("stream {} {} {counter}", hex(&book), hex(&stream));
        self.0.reads.lock().unwrap().insert(read);
        None
    }
}

impl sandbox_supervisor::test_buyer::Native for BuyerWallet {
    fn close(&self) {}
}

/// The customer's private work: the file it stores, how often it does and fails, the prompt of its
/// workload, the destination its command names, and how often its cleanup fails.
#[derive(Clone, Copy)]
struct Work {
    file: &'static str,
    prompt: &'static str,
    destination: &'static str,
    times: usize,
    failures: usize,
    failing_stops: usize,
}

const ONE: Work = Work {
    file: "vote=yes",
    prompt: "is it a yes",
    destination: "https://one.example",
    times: 1,
    failures: 0,
    failing_stops: 0,
};

/// The same allowed leakage with other values of other lengths, more work and more failures.
const TWO: Work = Work {
    file: "vote=certainly not",
    prompt: "or rather a no, for the reasons in the file",
    destination: "https://second.example",
    times: 3,
    failures: 2,
    failing_stops: 1,
};

/// One request of `observer` as the daughter answers it, with what it shows in every channel.
/// `plant` changes the headers of the answers on their way to the observer.
struct Watching<'a> {
    run: Run,
    router: Router,
    token: Option<[u8; 32]>,
    plant: Option<(&'static str, &'a str)>,
}

impl Watching<'_> {
    async fn sees(
        &mut self,
        observer: Observer,
        connection: u64,
        path: &str,
        body: Vec<u8>,
    ) -> Vec<u8> {
        let kind = match path.starts_with("/files?") {
            true => "application/octet-stream",
            false => "application/json",
        };
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", kind)
            .body(Body::from(body))
            .unwrap();
        if let Some(token) = self.token.filter(|_| !path.starts_with("/v1/")) {
            let token = hex(&token).parse().unwrap();
            request.headers_mut().insert("x-access-token", token);
        }
        request.extensions_mut().insert(ConnectionId(connection));
        request
            .extensions_mut()
            .insert(ConnectInfo(peer(connection)));
        let start = tokio::time::Instant::now();
        let mut response = self.router.clone().oneshot(request).await.unwrap();
        let time = start.elapsed();
        if let Some((name, value)) = self.plant {
            let value = value.parse().unwrap();
            response.headers_mut().insert(name, value);
        }
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let answer = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let answer = answer.to_vec();
        let text = String::from_utf8_lossy(&answer).into_owned();
        let length = ("length", answer.len().to_string());

        let run = &mut self.run;
        run.see(
            observer,
            Channel::Endpoints,
            vec![
                ("connection", connection.to_string()),
                ("path", path.to_owned()),
            ],
        );
        run.see(
            observer,
            Channel::Replies,
            vec![
                ("status", status.to_string()),
                length.clone(),
                ("answer", text.clone()),
            ],
        );
        match (status, path) {
            (200, "/v1/sandbox/attest") => {
                run.see(observer, Channel::Records, vec![length, ("record", text)]);
            }
            (200, "/v1/sandbox/session") if observer == Observer::Auditor => {
                run.see(observer, Channel::Proofs, vec![length, ("opening", text)]);
            }
            (200, _) => {}
            _ => run.see(observer, Channel::Diagnostics, vec![("error", text)]),
        }
        let mut metadata = vec![("time", format!("{time:?}"))];
        for (name, value) in &headers {
            let header = format!("{name}: {}", value.to_str().unwrap());
            run.raw.push(header.clone().into_bytes());
            metadata.push(("header", header));
        }
        run.see(observer, Channel::Metadata, metadata);
        run.raw.push(answer.clone());
        answer
    }
}

/// The lease of one run of `work` under `plan`, from its assignment to after its stop.
async fn observed(plan: Plan, work: Work, plant: Option<(&'static str, &str)>) -> Run {
    INFERENCE.with(|i| i.set(true));
    let dir = tempfile::tempdir().unwrap();
    let mut s = setup();
    let market = offered::market(&policy().models[0], &policy().providers[0], [50, 25, 80]);
    let chain = Arc::new(Watched {
        inner: s.chain.clone(),
        log: Arc::new(Log {
            market: market.1,
            ..Log::default()
        }),
        disk: dir.path().join("deals"),
    });
    s.lease = Lease::new(
        boot(),
        profile(),
        artifacts(),
        collateral(),
        Arc::new(EchoAttestor),
        chain.clone(),
        s.workload.clone(),
    )
    .unwrap();
    s.router = s.lease.clone().router();
    let socket = dir.path().join("envd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !String::from_utf8_lossy(&request).contains(work.file) {
                stream.read_buf(&mut request).await.unwrap();
            }
            let (length, file) = (work.file.len(), work.file);
            let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{file}");
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let files = std::array::from_fn(|_| socket.clone());
    let gateway = sandbox_supervisor::gateway::Gateway::new(socket, files, s.lease.clone());
    let router = s.router.clone().fallback_service(gateway.router());
    let mut w = Watching {
        run: Run {
            plan,
            seen: Vec::new(),
            raw: Vec::new(),
            private: vec![work.file, work.prompt, work.destination],
        },
        router,
        token: None,
        plant,
    };

    // The parent assigns, prepares the wallet, which the daughter inits, and delivers.
    let assigned = assign(&s).await;
    let prepare = session_request([0x28; 32], &LEASE, "prepare");
    w.sees(Observer::Parent, 1, "/v1/sandbox/attest", prepare)
        .await;
    s.lease.init_buyer_wallet().await;
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    let d = deliver(&s, &assigned, 1_000 + 3_600_000).await;

    // The customer's private work.
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    w.token = Some(token);
    tokio::time::timeout(Duration::from_secs(1_000), async {
        while s.lease.test_buyer().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let own = async |path: &str, body: String| {
        let mut request = Request::post(path)
            .header("x-access-token", hex(&token))
            .header("content-type", "application/octet-stream")
            .body(Body::from(body))
            .unwrap();
        request.extensions_mut().insert(ConnectionId(5));
        let response = w.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, body.to_vec())
    };
    for _ in 0..work.times {
        let answer = own("/files?path=a", work.file.into()).await;
        assert_eq!(answer, (200, work.file.as_bytes().to_vec()));
    }
    for _ in 0..work.failures {
        assert_eq!(own("/unknown", work.file.into()).await.0, 404);
    }
    let c0 = sandbox_supervisor::test_buyer::router(s.lease.clone());
    let prompt = serde_json::json!({
        "model": policy().models[0],
        "messages": [{"role": "user", "content": work.prompt}, {"role": "user", "content": work.destination}],
    });
    let prompt = serde_json::to_vec(&prompt).unwrap();
    // The prompt orders a deal, whose outcome does not come before the lease ends.
    let mut call = tokio::spawn(async move { post(&c0, 1, "/v1/chat/completions", prompt).await });
    tokio::select! {
        () = chain.log.ordered.notified() => {}
        answer = &mut call => panic!("no deal ordered: {:?}", answer.map(|a| a.0)),
    }

    // What everyone else gets, before and after the stop.
    let stops = &s.workload.failing_stops;
    stops.store(work.failing_stops, Ordering::SeqCst);
    let scope = Scope::from_canonical(&scope_body(&d.delivery)).unwrap();
    for stopped in [false, true] {
        if stopped {
            s.lease.closed().await;
        }
        let refused = format!("{{\"path\":\"/{}\"}}", work.destination);
        for (connection, path, body) in [
            (6, "/files?path=a", work.file.to_owned()),
            (5, "/filesystem.Filesystem/Stat", refused),
        ] {
            let body = body.into_bytes();
            w.sees(Observer::Stranger, connection, path, body).await;
        }
        for (path, body) in [
            ("/v1/sandbox/attest", boot_request([0x62; 32])),
            (
                "/v1/sandbox/attest",
                session_request([0x63; 32], &LEASE, "delivery"),
            ),
            ("/v1/sandbox/assign", d.handoff.clone()),
        ] {
            w.sees(Observer::Parent, 1, path, body).await;
        }
        let live = session_request([0x64; 32], &LEASE, "live");
        w.sees(Observer::Auditor, 7, "/v1/sandbox/attest", live)
            .await;
        for opening in ["delivery", "live"] {
            let read = session::read_request(&scope, opening, 0);
            let answer = w.sees(Observer::Auditor, 7, "/v1/sandbox/session", read);
            let opened = answer.await;
            if !stopped {
                // Both views are of one Session.
                let v: Value = serde_json::from_slice(&opened).unwrap();
                let record = match opening {
                    "delivery" => &v["session"]["record"],
                    _ => &v["record"],
                };
                let record = Session::from_canonical(&serde_json::to_vec(record).unwrap());
                assert_eq!(record.unwrap(), d.delivery.manifest);
            }
        }
    }

    assert_ne!(call.await.unwrap().0, 200);

    let mut run = w.run;
    for facts in std::mem::take(&mut *chain.log.calls.lock().unwrap()) {
        let raw = facts.iter().map(|(_, v)| v.as_str()).collect::<String>();
        run.raw.push(raw.into_bytes());
        run.see(Observer::Chain, Channel::Transactions, facts);
    }
    for read in std::mem::take(&mut *chain.log.reads.lock().unwrap()) {
        run.raw.push(read.clone().into_bytes());
        run.see(
            Observer::Chain,
            Channel::Transactions,
            vec![("asked", read)],
        );
    }
    let mut paths = vec![dir.path().to_owned()];
    let mut files = Vec::new();
    while let Some(path) = paths.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                paths.push(entry.path());
            } else if kind.is_file() {
                run.raw.push(std::fs::read(entry.path()).unwrap());
            }
            let size = entry.metadata().unwrap().len().to_string();
            files.push((entry.file_name().into_string().unwrap(), size));
        }
    }
    // Each run draws the names of its deals.
    files.sort_by_key(|(file, size)| (masked(file), size.clone()));
    for (file, size) in files {
        let size = ("size", size);
        run.see(
            Observer::Host,
            Channel::Diagnostics,
            vec![("file", file), size],
        );
    }
    run
}

fn plan() -> Plan {
    PLAN.into()
}

/// SSSC-12, FR-08, SEC-09, Acceptance A49: two whole leases with other private files, prompts,
/// destinations, failures and cleanup give the stranger, the parent, the auditor, the host and the
/// chain outside the lease the same view each, channel by channel, headers and times included.
#[tokio::test(start_paused = true)]
async fn every_observer_gets_the_same_view_of_two_private_works() {
    let one = observed(plan(), ONE, None).await;
    let two = observed(plan(), TWO, None).await;
    for observer in OBSERVERS {
        for (channel, _) in PLAN {
            let views = [&one, &two].map(|run| run.view(observer, channel));
            assert_eq!(views[0], views[1], "{observer:?} {channel:?}");
        }
    }
    assert!(one.clean() && two.clean());
    assert_eq!(compare(&one, &two), Verdict::Same);

    // Each observer did see what it can see.
    let channels = |observer| -> Vec<Channel> {
        let of = PLAN.map(|(channel, _)| channel).into_iter();
        of.filter(|channel| !one.view(observer, *channel).is_empty())
            .collect()
    };
    use Channel::*;
    let refused = [Replies, Endpoints, Diagnostics, Metadata];
    assert_eq!(channels(Observer::Stranger), refused);
    let parent = [Records, Replies, Endpoints, Diagnostics, Metadata];
    assert_eq!(channels(Observer::Parent), parent);
    assert_eq!(channels(Observer::Chain), [Transactions]);
    let auditor = [Records, Proofs, Replies, Endpoints, Diagnostics, Metadata];
    assert_eq!(channels(Observer::Auditor), auditor);
    assert_eq!(channels(Observer::Host), [Diagnostics]);
    // The wallet's init and the order that the prompt caused, to the Book of the policy's model.
    let sent = one.view(Observer::Chain, Transactions);
    let sent: Vec<_> = sent.iter().filter(|s| s.facts[0].0 == "method").collect();
    let methods: Vec<_> = sent.iter().map(|s| s.facts[0].1.as_str()).collect();
    assert_eq!(methods, ["init", "market.order"]);
}

/// SEC-09: the public plan names each of the seven channels once with what it may show, and both
/// runs fill all of them; a run whose plan lacks a channel or allows something else in one is
/// incomparable, however equal its answers are.
#[tokio::test(start_paused = true)]
async fn the_frozen_plan_names_all_seven_channels() {
    let one = observed(plan(), ONE, None).await;
    let two = observed(plan(), TWO, None).await;
    assert_eq!(plan().len(), 7);
    for run in [&one, &two] {
        let shown: BTreeSet<Channel> = run.seen.iter().map(|s| s.channel).collect();
        assert!(shown.iter().eq(plan().keys()));
    }
    assert_eq!(compare(&one, &two), Verdict::Same);
    for (channel, allowed) in PLAN {
        let mut lacking = two.clone();
        lacking.plan.remove(&channel);
        let mut changed = two.clone();
        changed.plan.insert(channel, &allowed[1..]);
        for other in [&lacking, &changed] {
            assert_eq!(compare(&one, other), Verdict::Incomparable, "{channel:?}");
        }
        // A run that shows more than its own plan allows is no equal run either.
        let both = [&one, &two].map(|run| {
            let mut run = run.clone();
            run.plan.insert(channel, &[]);
            run
        });
        assert_eq!(
            compare(&both[0], &both[1]),
            Verdict::Different,
            "{channel:?}"
        );
    }
}

/// SEC-09: one difference in one channel, a header with a size, a count or a digest included, is
/// found, and so is a digest of the private value that both runs show alike.
#[tokio::test(start_paused = true)]
async fn one_difference_in_any_channel_is_found() {
    let one = observed(plan(), ONE, None).await;
    let two = observed(plan(), TWO, None).await;
    assert_eq!(compare(&one, &two), Verdict::Same);
    for (channel, _) in PLAN {
        let at = two.seen.iter().position(|s| s.channel == channel).unwrap();
        for fact in 0..two.seen[at].facts.len() {
            let mut other = two.clone();
            other.seen[at].facts[fact].1.push('1');
            assert_eq!(compare(&one, &other), Verdict::Different, "{channel:?}");
        }
        let mut more = two.clone();
        more.seen.push(two.seen[at].clone());
        assert_eq!(compare(&one, &more), Verdict::Different, "{channel:?}");
        let mut fewer = two.clone();
        fewer.seen.remove(at);
        assert_eq!(compare(&one, &fewer), Verdict::Different, "{channel:?}");
    }

    let digest = |work: Work| hex(&sha256(work.file.as_bytes()));
    let sizes = [ONE, TWO].map(|work| work.file.len().to_string());
    let counts = [ONE, TWO].map(|work| work.times.to_string());
    let digests = [ONE, TWO].map(digest);
    for (name, values) in [
        ("x-size", sizes),
        ("x-count", counts),
        ("x-digest", digests),
    ] {
        let one = observed(plan(), ONE, Some((name, &values[0]))).await;
        let two = observed(plan(), TWO, Some((name, &values[1]))).await;
        assert_eq!(compare(&one, &two), Verdict::Different, "{name}");
    }
    // The same neutral header in both is no difference.
    let neutral = Some(("x-size", "0"));
    let one = observed(plan(), ONE, neutral).await;
    let two = observed(plan(), TWO, neutral).await;
    assert_eq!(compare(&one, &two), Verdict::Same);
}

/// Acceptance §9 "a destination digest drawn from a small known set": of a few known destinations
/// an observer finds the provider that the inference policy publishes by its digest, and none that
/// only the customer's private work names.
#[tokio::test(start_paused = true)]
async fn only_a_published_destination_is_found_by_its_digest() {
    let run = observed(plan(), ONE, None).await;
    let text = |bytes: &Vec<u8>| String::from_utf8_lossy(bytes).into_owned();
    let seen: String = run.raw.iter().map(text).collect();
    let published = policy().providers[0].clone();
    let known = [&published, ONE.destination, TWO.destination];
    let of_policy = known.map(|provider| {
        let mut policy = policy();
        policy.providers = vec![provider.into()];
        seen.contains(&hex(&policy.sha256()))
    });
    assert_eq!(of_policy, [true, false, false]);
    for destination in [ONE.destination, TWO.destination] {
        for digest in [
            sha256(destination.as_bytes()),
            sandbox_records::crypto::blake3(destination.as_bytes()),
        ] {
            assert!(!seen.contains(&hex(&digest)));
        }
        assert!(!seen.contains(destination));
    }
}
