//! Buyer TLS -> seller -> real miner Unix API -> existing HTTPS bench dummy.
//! The wallet and stream below are explicit local test doubles, not AVM contracts.
use super::buyer::{self, Answer, Deal, Keys, Next};
use super::formal_oracles::{failed_recovery, p10_reads, p10_refusal, p10_uncovered, ChainIo};
use super::router;
use super::*;
use crate::{key_mark::KeyMark, seal::Found};
use rand_core::RngCore;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::AtomicI64,
};
use tee_seller::{
    Chain, ChainUpdate, Event, Fees, GuestClock, Identities, Runtime, Seller, TlsIdentity,
    WalletCall,
};
#[path = "../../../tee-seller/tests/support/mod.rs"]
pub(super) mod fixture;

struct ProviderProcess(Child);
impl Drop for ProviderProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts the bench mock of `args`, its path first, and waits until it listens on `port`.
async fn start_dummy(args: &[OsString], port: u16, log: &Path) -> ProviderProcess {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .unwrap();
    let provider = ProviderProcess(
        Command::new(&args[0])
            .args(&args[1..])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    provider
}

#[derive(Default)]
struct LocalWalletAndStream {
    calls: Mutex<Vec<(u64, WalletCall)>>,
    events: Mutex<Vec<Event>>,
    lookup: Mutex<Vec<Event>>,
    reads: AtomicUsize,
    clock_skew: AtomicI64,
    block_reads: AtomicUsize,
    /// G8, X1: the events this chain executed, once each, for the native
    /// balance of each stream.
    executed: Mutex<BTreeMap<Vec<u8>, Event>>,
    controlled: Mutex<Option<Arc<ControlledChain>>>,
}

/// A separate gate for each background read. Reaching the next entry proves
/// the preceding event batch and balance results have returned to the seller.
struct ControlledChain {
    view_task: Mutex<Option<tokio::task::Id>>,
    entered: AtomicUsize,
    changed: Notify,
    blocks: Mutex<Vec<ChainUpdate>>,
    release: Semaphore,
    gross_opening: Option<u64>,
    calls: Mutex<Vec<(bool, ChainIo)>>,
    stages: Mutex<Vec<(tokio::task::Id, ChainIo, &'static str)>>,
}

impl ControlledChain {
    fn new() -> Self {
        Self {
            view_task: Mutex::new(None),
            entered: AtomicUsize::new(0),
            changed: Notify::new(),
            blocks: Mutex::new(Vec::new()),
            release: Semaphore::new(0),
            gross_opening: None,
            calls: Mutex::new(Vec::new()),
            stages: Mutex::new(Vec::new()),
        }
    }

    fn supply(&self, block: ChainUpdate) {
        self.blocks.lock().unwrap().push(block);
        self.release.add_permits(1);
    }

    async fn waiting_at(&self, number: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let changed = self.changed.notified();
                if self.entered.load(Ordering::SeqCst) >= number {
                    break;
                }
                changed.await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("MK-07.N01 INCONCLUSIVE: background view gate {number}"));
    }

    fn bind_view(&self, task: tokio::task::Id) -> bool {
        *self.view_task.lock().unwrap().get_or_insert(task) == task
    }

    fn cut(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    fn request_between(
        &self,
        interval: std::ops::Range<usize>,
        stream: [u8; 64],
        n: u64,
    ) -> (Vec<ChainIo>, bool) {
        let calls = self.calls.lock().unwrap();
        let mut terminal = false;
        let mut request = Vec::new();
        for (background, call) in &calls[interval] {
            match call {
                ChainIo::WalletWrite(to, method, Some(request_n))
                    if *to == stream
                        && *request_n == n
                        && matches!(method.as_str(), "invoice" | "refusal")
                        && !terminal =>
                {
                    terminal = true;
                }
                ChainIo::WalletWrite(..) => request.push(call.clone()),
                _ if !background => request.push(call.clone()),
                _ => {}
            }
        }
        (request, terminal)
    }
}
/// Retain the terminal stage even when an attempted read is cancelled.
struct ObservedRead {
    trace: Arc<ControlledChain>,
    task: tokio::task::Id,
    operation: ChainIo,
    complete: bool,
}

impl ObservedRead {
    fn new(trace: Arc<ControlledChain>, operation: ChainIo) -> Self {
        let read = Self {
            trace,
            task: tokio::task::id(),
            operation,
            complete: false,
        };
        read.stage("entered");
        read
    }

    fn stage(&self, stage: &'static str) {
        self.trace
            .stages
            .lock()
            .unwrap()
            .push((self.task, self.operation.clone(), stage));
    }
}

impl Drop for ObservedRead {
    fn drop(&mut self) {
        self.stage(if self.complete {
            "returned"
        } else {
            "cancelled"
        });
    }
}

#[tokio::test]
async fn p10_trace_rejects_foreign_view_delayed_invoice_and_duplicate_handover() {
    let trace = Arc::new(ControlledChain::new());
    let chain = Arc::new(LocalWalletAndStream::default());
    *chain.controlled.lock().unwrap() = Some(trace.clone());
    let background = {
        let chain = chain.clone();
        tokio::spawn(async move { chain.next_events().await })
    };
    trace.waiting_at(1).await;
    let competing = {
        let chain = chain.clone();
        tokio::spawn(async move { chain.next_events().await })
    };
    assert!(competing.await.unwrap().is_err());
    let stream = fixture::STREAM;
    let (observed, terminal) = trace.request_between(0..trace.cut(), stream, 1);
    assert!(!terminal);
    assert!(p10_reads(&observed, None).is_err());
    {
        let stages = trace.stages.lock().unwrap();
        assert_eq!(stages.len(), 4, "{stages:?}");
        assert_ne!(stages[0].0, stages[2].0);
    }
    let at = trace.cut();
    chain.record(ChainIo::WalletWrite(stream, "invoice".into(), Some(1)));
    let next = trace.cut();
    assert!(p10_reads(&trace.request_between(at..next, stream, 2).0, None).is_err());
    chain.record(ChainIo::WalletWrite(stream, "handover".into(), None));
    assert!(p10_reads(&trace.request_between(next..trace.cut(), stream, 3).0, None).is_err());
    background.abort();
    assert!(matches!(background.await, Err(error) if error.is_cancelled()));
    assert_eq!(trace.stages.lock().unwrap().last().unwrap().2, "cancelled");
}

/// P13: the newest block this far ahead of the host clock, in seconds.
const BAD_SKEW: i64 = 7;
fn chain_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
impl LocalWalletAndStream {
    fn controlled(&self) -> Option<Arc<ControlledChain>> {
        self.controlled.lock().unwrap().clone()
    }
    fn record(&self, call: ChainIo) {
        if let Some(trace) = self.controlled() {
            let task = *trace.view_task.lock().unwrap();
            let background = task.is_some() && task == tokio::task::try_id();
            trace.calls.lock().unwrap().push((background, call));
        }
    }
    fn execute(&self, events: &[Event]) {
        let mut executed = self.executed.lock().unwrap();
        for event in events {
            executed
                .entry(event.id.clone())
                .or_insert_with(|| event.clone());
        }
    }
    async fn block_time_ms(&self) -> Result<u64, String> {
        // P13: each read shows a newer block; its milliseconds count the reads.
        let reads = self.block_reads.fetch_add(1, Ordering::SeqCst) as u64;
        Ok(
            (chain_now() as i64 + self.clock_skew.load(Ordering::SeqCst)) as u64 * 1000
                + reads.min(999),
        )
    }
}

#[async_trait]
impl Chain for LocalWalletAndStream {
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        if wallet != b"LOCAL TEST-ONLY WALLET FORMAT" {
            return Err("invalid local wallet fixture".into());
        }
        Ok(fixture::WALLET)
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if let Some(trace) = self.controlled() {
            let background = trace.bind_view(tokio::task::id());
            self.record(ChainIo::EventView);
            let mut observed = ObservedRead::new(trace.clone(), ChainIo::EventView);
            if !background {
                observed.complete = true;
                return Err("view called outside its controlled worker".into());
            }
            observed.stage("waiting");
            trace.entered.fetch_add(1, Ordering::SeqCst);
            trace.changed.notify_one();
            trace.release.acquire().await.unwrap().forget();
            let block = trace.blocks.lock().unwrap().remove(0);
            self.execute(&block.events);
            observed.complete = true;
            return Ok(block);
        }
        let events = std::mem::take(&mut *self.events.lock().unwrap());
        self.execute(&events);
        if events.is_empty() {
            // Test double: its chain makes one block per second, and a read
            // waits for the next one when it has no events (P13).
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Ok(ChainUpdate {
            events,
            block_time_ms: self.block_time_ms().await?,
        })
    }
    async fn lookup_deal(&self, deal: [u8; 64]) -> Result<ChainUpdate, String> {
        let operation = ChainIo::DealEvents(deal);
        self.record(operation.clone());
        let mut observed = self
            .controlled()
            .map(|trace| ObservedRead::new(trace, operation));
        let events = self.lookup.lock().unwrap().clone();
        let block_time_ms = self.block_time_ms().await?;
        if let Some(read) = &mut observed {
            read.complete = true;
        }
        Ok(ChainUpdate {
            events,
            block_time_ms,
        })
    }
    /// G8, X1: the stream's fundings less each paid invoice with its
    /// commission (50 bp of these fixtures) and the payout of 3. Fixture
    /// fundings name the free money; a deal's first funding also brought
    /// what its Stream's invoice keeps (S3).
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        self.record(ChainIo::Balance(stream));
        let amount = |data: &Value| match &data["amount"] {
            Value::String(amount) => amount.parse::<u128>().unwrap_or(0),
            amount => u128::from(amount.as_u64().unwrap_or(0)),
        };
        let mut balance = None;
        let mut gross_opening = false;
        let mut debit_total = 0u128;
        for event in self.executed.lock().unwrap().values() {
            if event.name == "tee.stream.funded" && event.source == stream {
                if let Some(gross) = event.data["fixture_gross_opening"].as_u64() {
                    gross_opening = true;
                    *balance.get_or_insert(0) += u128::from(gross);
                } else {
                    *balance.get_or_insert(0) += amount(&event.data);
                }
            }
            let paid = amount(&event.data);
            if event.name == "tee.request.closed"
                && event.data["stream"] == hex::encode(stream)
                && matches!(event.data["status"].as_u64(), Some(1 | 6))
                && paid > 0
            {
                let debit = paid + (paid * 50).div_ceil(10_000) + 3;
                debit_total += debit;
            }
        }
        balance.map(|amount| {
            let protected = if gross_opening { 0 } else { fixture::keep() };
            (amount + protected).saturating_sub(debit_total)
        })
    }
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        assert_eq!(wallet, b"LOCAL TEST-ONLY WALLET FORMAT");
        let operation = ChainIo::WalletWrite(call.to, call.method.clone(), call.body["n"].as_u64());
        self.record(operation.clone());
        let mut dispatch = self
            .controlled()
            .map(|trace| ObservedRead::new(trace, operation));
        self.calls.lock().unwrap().push((nonce_ms, call));
        if let Some(dispatch) = &mut dispatch {
            dispatch.complete = true;
        }
        Ok(())
    }
    async fn idle_boost_eligible(&self, _: [u8; 32], _: u64, _: u64) -> bool {
        self.record(ChainIo::Eligibility);
        false
    }
    async fn message_status(&self, _: &str, _: &str) -> Option<String> {
        self.record(ChainIo::MessageStatus);
        None
    }
    async fn book_account(&self, _: &str) -> Result<tee_seller::BookAccount, String> {
        self.record(ChainIo::BookAccount);
        Err("no network node".into())
    }
    async fn book_init_funding(&self) -> Result<u128, String> {
        self.record(ChainIo::BookFunding);
        Err("no network node".into())
    }
    async fn deploy_book(&self, _: &[u8], _: &str) -> Result<(), tee_seller::SendError> {
        self.record(ChainIo::DeployBook);
        Err(tee_seller::SendError::Refused("no network node".into()))
    }
}
#[derive(Default)]
struct SellerTestClock {
    clock: fixture::FakeClock,
    settings: Mutex<Vec<(u64, bool)>>,
}

impl std::ops::Deref for SellerTestClock {
    type Target = fixture::FakeClock;

    fn deref(&self) -> &Self::Target {
        &self.clock
    }
}

impl GuestClock for SellerTestClock {
    fn monotonic_ms(&self) -> u64 {
        self.clock.monotonic_ms()
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn set_ms(&self, ms: u64) -> bool {
        let accepted = self.clock.set_ms(ms);
        self.settings.lock().unwrap().push((ms, accepted));
        accepted
    }
}

struct SellerHarness {
    provider: Option<ProviderProcess>,
    _temporary: TempDir,
    _sockets: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    runtime: Arc<Runtime>,
    clock: Arc<SellerTestClock>,
    chain: Arc<LocalWalletAndStream>,
    deals: Vec<Deal>,
    buyer: reqwest::Client,
    address: std::net::SocketAddr,
    sign: [u8; 32],
    tool: reqwest::Client,
    miner: Arc<Miner>,
    cert: Vec<u8>,
}
impl Drop for SellerHarness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
fn ev(source: [u8; 64], name: &str, data: Value) -> Event {
    static ID: AtomicUsize = AtomicUsize::new(1);
    Event {
        id: ID.fetch_add(1, Ordering::SeqCst).to_be_bytes().to_vec(),
        source,
        name: name.into(),
        data,
        block_time: chain_now(),
    }
}
/// A deal of the harness: its stream, model, length and funds.
struct DealSpec {
    stream: [u8; 64],
    model: &'static str,
    provider: &'static str,
    length: u64,
    funds: u64,
}
/// P9: a listener at port 8701 of a loopback address of its own, which the handover gives (C2).
pub(super) async fn listen() -> TcpListener {
    listen_at(8701).await
}
/// A listener at `port` of a loopback address of its own.
pub(super) async fn listen_at(port: u16) -> TcpListener {
    loop {
        let [a, b, c] = rand_core::OsRng.next_u32().to_be_bytes()[1..]
            .try_into()
            .unwrap();
        let address = std::net::Ipv4Addr::new(127, a, b.max(1), c.clamp(1, 254));
        match TcpListener::bind((address, port)).await {
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
            listener => return listener.unwrap(),
        }
    }
}
/// The second model, served by a second profile of the same provider.
pub(super) const SECOND: &str = "second";
const BOOK2: [u8; 64] = [0x28; 64];
fn book_of(model: &str) -> [u8; 64] {
    if model == SECOND {
        BOOK2
    } else {
        fixture::BOOK
    }
}
pub(super) fn profile_of(model: &str) -> &'static str {
    if model == SECOND {
        fixture::SECOND_PROVIDER
    } else {
        fixture::PROVIDER
    }
}
/// Runs before the probe request is sent to the provider.
type ProbeSendObserver = Arc<dyn Fn() + Send + Sync>;

/// The real miner over the existing HTTPS dummy, with its operator API and its seller's socket.
pub(super) struct MinerSide {
    provider: Option<ProviderProcess>,
    /// The provider dummy's command line and port, to start it again.
    dummy: (Vec<OsString>, u16),
    _temporary: TempDir,
    _sockets: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    pub(super) miner: Arc<Miner>,
    pub(super) profiles: Vec<u8>,
    pub(super) socket: PathBuf,
    /// The `sandbox` tool socket that serves `POST /v1/sandbox/sign`.
    /// The approved NetworkRelease release input (Interfaces §3), installed into every miner
    /// the key mark builds once it is set.
    pub(super) network_release: Arc<std::sync::OnceLock<sandbox_records::NetworkRelease>>,
    tool: reqwest::Client,
    /// The operator TCP API's base URL (T §9).
    pub(super) operator: String,
    pub(super) owner: SigningKey,
    /// The status when it was read last (T §9.1).
    pub(super) status: Value,
    /// Connection outcomes from the actual provider client's transport.
    pub(super) provider_connections: Arc<Mutex<Vec<Option<std::io::ErrorKind>>>>,
    pub(super) probe_send_observer: Arc<Mutex<Option<ProbeSendObserver>>>,
}
impl MinerSide {
    /// The provider dummy streams `chunks` events, one each millisecond; `two` adds the second profile.
    pub(super) async fn start(chunks: u32, two: bool) -> Self {
        Self::start_profiles(chunks, two.then_some(SECOND), None).await
    }

    pub(super) async fn with_shared_model(chunks: u32) -> Self {
        Self::start_profiles(chunks, Some("canonical"), None).await
    }

    pub(super) async fn scripted(provider: Arc<router::Provider>) -> Self {
        Self::start_profiles(0, None, Some(provider)).await
    }

    async fn start_profiles(
        chunks: u32,
        alternate_model: Option<&str>,
        scripted: Option<Arc<router::Provider>>,
    ) -> Self {
        raise_descriptor_limit();
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        let temporary = tempfile::Builder::new()
            .prefix("seller-e2e-")
            .tempdir_in(target.parent().unwrap())
            .unwrap();
        let identity = rcgen::generate_simple_self_signed(vec!["provider.test".into()]).unwrap();
        let cert_path = temporary.path().join("dummy-cert.pem");
        let key_path = temporary.path().join("dummy-key.pem");
        std::fs::write(&cert_path, identity.cert.pem()).unwrap();
        std::fs::write(&key_path, identity.key_pair.serialize_pem()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let provider_port = listener.local_addr().unwrap().port();
        let mock = target.join("debug/mock");
        let dummy: [OsString; 6] = [
            mock.into(),
            provider_port.to_string().into(),
            chunks.to_string().into(),
            "1".into(),
            cert_path.into(),
            key_path.into(),
        ];
        let log = temporary.path().join("dummy.log");
        let mut tasks = Vec::new();
        let provider = if let Some(state) = scripted {
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
            )
            .unwrap();
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(tls));
            tasks.push(tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let (acceptor, state) = (acceptor.clone(), state.clone());
                    tokio::spawn(async move {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            router::serve_script(tls, state).await;
                        }
                    });
                }
            }));
            None
        } else {
            drop(listener);
            assert!(
                Path::new(&dummy[0]).is_file(),
                "build the existing bench mock before seller acceptance tests"
            );
            Some(start_dummy(&dummy, provider_port, &log).await)
        };
        let provider_connections = Arc::new(Mutex::new(Vec::new()));
        let connections = provider_connections.clone();
        let provider_client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_info(true)
            .add_root_certificate(reqwest::Certificate::from_der(identity.cert.der()).unwrap())
            .resolve("provider.test", ([127, 0, 0, 1], provider_port).into())
            .connector_layer(tower::layer::layer_fn(move |connector| {
                let connections = connections.clone();
                tower::ServiceBuilder::new()
                    .map_result(move |result: Result<_, tower::BoxError>| {
                        let kind = result.as_ref().err().map(|error| {
                            let mut cause = Some(error.as_ref() as &dyn std::error::Error);
                            while let Some(error) = cause {
                                if let Some(io) = error.downcast_ref::<std::io::Error>() {
                                    if io.kind() == std::io::ErrorKind::ConnectionRefused {
                                        return io.kind();
                                    }
                                }
                                cause = error.source();
                            }
                            std::io::ErrorKind::Other
                        });
                        connections.lock().unwrap().push(kind);
                        result
                    })
                    .service(connector)
            }))
            .build()
            .unwrap();
        let mut profiles = json!({"v":1,"profiles":{(fixture::PROVIDER):{"plugin":"bench",
            "origins":{"api":format!("https://provider.test:{provider_port}")},"params":{},
            "request_overrides":{"models":null},"data_policy":"unspecified",
            "models":{"canonical":{"provider_model":"deepseek/deepseek-chat-v3.1","reported":["deepseek/deepseek-chat-v3.1"]}}}}});
        if let Some(model) = alternate_model {
            // Several profiles each take part of the miner's slots.
            profiles["profiles"][fixture::PROVIDER]["max_concurrent"] = json!(64);
            let mut second = profiles["profiles"][fixture::PROVIDER].clone();
            second["models"] = json!({model:second["models"]["canonical"].clone()});
            profiles["profiles"][fixture::SECOND_PROVIDER] = second;
        }
        let profiles = serde_json::to_vec(&profiles).unwrap();
        let file = profiles.clone();
        let network_release = Arc::new(std::sync::OnceLock::new());
        let installed = network_release.clone();
        let probe_send_observer = Arc::new(Mutex::new(None::<ProbeSendObserver>));
        let observer = probe_send_observer.clone();
        let (key_mark, _failed) = KeyMark::new(Found::default(), move |_, mut stop| {
            let miner = Miner::new_for_test(
                &file,
                vec!["seller".into()],
                vec![Box::new(super::bench::BenchPlugin {
                    before_probe_send: Some({
                        let observer = observer.clone();
                        Arc::new(move || {
                            if let Some(observe) = observer.lock().unwrap().as_ref() {
                                observe();
                            }
                        })
                    }),
                })],
                Arc::new(super::synthetic_snp::attestor()),
                provider_client.clone(),
            )?;
            if let Some(release) = installed.get() {
                miner.set_network_release(*release);
            }
            let certificates = crate::tls::CertificateState::new(miner.tls_identity());
            let maintain: futures_util::future::BoxFuture<_> = Box::pin(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
                Ok(())
            });
            Ok((miner, Arc::new(certificates), maintain))
        });
        let operator_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let operator_address = operator_listener.local_addr().unwrap();
        let router = key_mark.clone().operator_router();
        tasks.push(tokio::spawn(async move {
            axum::serve(operator_listener, router).await.unwrap();
        }));
        let sockets = socket_directory();
        let socket = sockets.path().join("miner.sock");
        let unix = UnixListener::bind(&socket).unwrap();
        let router = key_mark.clone().tool_router("seller");
        tasks.push(tokio::spawn(async move {
            axum::serve(unix, router).await.unwrap();
        }));
        let tool = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(socket.as_path())
            .build()
            .unwrap();
        // T §6.1: the miner's keys exist from its first body on.
        let admitted = tool.put("http://miner/v1/tool/admitted");
        let body = json!({"releases":[],"critical_at":0,"transfer_critical_at":0,"chain_time":0,"valid_until":0,"policy_selection":hex::encode([0u8; 32])});
        let created = admitted.json(&body).send().await.unwrap();
        created.error_for_status().unwrap();
        let mut side = Self {
            provider,
            dummy: (dummy.into(), provider_port),
            _temporary: temporary,
            _sockets: sockets,
            tasks,
            miner: key_mark.current().unwrap().miner.clone(),
            profiles,
            socket,
            network_release,
            tool,
            operator: format!("http://{operator_address}"),
            owner: SigningKey::from_bytes(&[0x69; 32]),
            status: Value::Null,
            provider_connections,
            probe_send_observer,
        };
        side.read_status().await;
        side
    }
    /// T §9.1: the status of the miner's current keys.
    pub(super) async fn read_status(&mut self) {
        let operator = reqwest::Client::builder().no_proxy().build().unwrap();
        let status = operator.get(format!("{}/v1/status", self.operator));
        self.status = status.send().await.unwrap().json().await.unwrap();
    }
    pub(super) fn sign(&self) -> [u8; 32] {
        decode32(self.status["key_manifest"]["sign"].as_str().unwrap())
    }
    pub(super) fn stop_provider(&mut self) {
        let process = &mut self.provider.as_mut().unwrap().0;
        process.kill().unwrap();
        process.wait().unwrap();
    }
    /// Starts the provider dummy again; a `status` other than 200 answers every request.
    /// Each stream keeps its duration and usage but has at most as many events as the
    /// probe's own output bound: the recovery group re-demonstrates the whole held level
    /// at once (T §10.9), so thousands of members each read the restarted dummy's stream.
    pub(super) async fn restart_provider(&mut self, status: u16) {
        drop(self.provider.take());
        let (dummy, port) = &self.dummy;
        let mut args = dummy.clone();
        let number = |arg: &OsString| arg.to_str().unwrap().parse::<u64>().unwrap();
        let (chunks, interval) = (number(&args[2]), number(&args[3]));
        let bound = super::bench::BenchPlugin::default().probe_body()["max_tokens"]
            .as_u64()
            .unwrap();
        let events = chunks.min(bound);
        let spacing = (chunks * interval).checked_div(events).unwrap_or(interval);
        args[2] = events.to_string().into();
        args[3] = spacing.to_string().into();
        // The bench mock's defaults of the arguments before `status`.
        let defaults = ["127.0.0.1", "deepseek/deepseek-chat-v3.1", "812", "500"];
        args.extend(defaults.map(OsString::from));
        args.push(status.to_string().into());
        let log = self._temporary.path().join("dummy.log");
        self.provider = Some(start_dummy(&args, *port, &log).await);
    }
    pub(super) fn seller_tool(&self) -> &reqwest::Client {
        &self.tool
    }
    /// T §9.2: the owner binds the miner.
    pub(super) async fn bind(&self, request: &Value) {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .put(format!("{}/v1/operator", self.operator))
            .json(request)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    /// T §9.4: the operator's secret request `seq`.
    pub(super) async fn secret(&self, seq: u64, kind: &str, target: &str, plaintext: &[u8]) {
        let kem = decode32(self.status["key_manifest"]["kem"].as_str().unwrap());
        let secret = secret_request(&self.owner, self.sign(), kem, kind, target, seq, plaintext);
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}/v1/secrets", self.operator))
            .json(&secret)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    /// T §10.5: a report for `nonce`.
    pub(super) async fn attest(&self, nonce: [u8; 32]) -> Value {
        let reply = self
            .tool
            .post("http://miner/v1/attest")
            .json(&json!({"nonce":hex::encode(nonce)}))
            .send()
            .await
            .unwrap();
        reply.error_for_status().unwrap().json().await.unwrap()
    }
    /// Drive ordinary seller refreshes until its first claims qualify every selected pair.
    async fn probed(&self, runtime: &Runtime, pairs: &[(&str, &str)]) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                runtime.refresh().await.unwrap();
                let status: Value = self
                    .tool
                    .get("http://miner/v1/status")
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if pairs.iter().all(|(model, provider)| {
                    status["profiles"][provider]["probe"][model]["ok"] == true
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
}
impl SellerHarness {
    async fn stop_tasks(mut self) {
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }

    async fn start() -> Self {
        Self::start_with(vec![DealSpec {
            stream: fixture::STREAM,
            model: "canonical",
            provider: fixture::PROVIDER,
            length: 4096,
            funds: 1_000_000,
        }])
        .await
    }
    async fn start_with(specs: Vec<DealSpec>) -> Self {
        Self::start_with_chunks(specs, 8).await
    }
    /// The provider dummy streams `chunks` events, one each millisecond.
    async fn start_with_chunks(specs: Vec<DealSpec>, chunks: u32) -> Self {
        Self::start_with_chain(specs, chunks, None).await
    }

    async fn start_with_chain(
        specs: Vec<DealSpec>,
        chunks: u32,
        controlled: Option<Arc<ControlledChain>>,
    ) -> Self {
        let two = specs.iter().any(|d| d.model == SECOND);
        let shared = specs
            .iter()
            .any(|d| d.model == "canonical" && d.provider == fixture::SECOND_PROVIDER);
        let side = if shared {
            MinerSide::with_shared_model(chunks).await
        } else {
            MinerSide::start(chunks, two).await
        };
        Self::start_on(side, specs, controlled).await
    }

    async fn start_on(
        side: MinerSide,
        specs: Vec<DealSpec>,
        controlled: Option<Arc<ControlledChain>>,
    ) -> Self {
        let two = specs.iter().any(|d| d.model == SECOND);
        let models: Vec<&str> = if two {
            vec!["canonical", SECOND]
        } else {
            vec!["canonical"]
        };
        let shared = specs
            .iter()
            .any(|d| d.model == "canonical" && d.provider == fixture::SECOND_PROVIDER);
        let mut pairs: Vec<_> = models.iter().map(|&m| (m, profile_of(m))).collect();
        if shared {
            pairs.push(("canonical", fixture::SECOND_PROVIDER));
        }
        let sign = side.sign();
        side.bind(&owner_binding::signed_operator_request(
            &side.owner,
            &side.status,
        ))
        .await;
        let listener = listen().await;
        let address = listener.local_addr().unwrap();
        let mut config = fixture::config();
        config["address"] = json!(address.to_string());
        // Market P2: the raw collateral beside the cache key, the local handoff opening.
        config["collateral"] = serde_json::to_value(super::synthetic_snp::collateral()).unwrap();
        if two {
            config["models"][SECOND][profile_of(SECOND)] =
                config["models"]["canonical"][profile_of("canonical")].clone();
        }
        // M P2: the config sells each pair; the shared model also from the second endpoint.
        if shared {
            config["models"]["canonical"][fixture::SECOND_PROVIDER] =
                config["models"]["canonical"][profile_of("canonical")].clone();
        }
        // Each pair carries its fixture's deals plus one available slot to offer.
        for &(model, provider) in &pairs {
            let deals = specs
                .iter()
                .filter(|spec| spec.model == model && spec.provider == provider)
                .count();
            config["models"][model][provider]["deals"] = json!(deals + 1);
        }
        let config = serde_json::to_vec(&config).unwrap();
        for (seq, kind, target, plaintext) in [
            (
                1,
                "provider_credential",
                fixture::PROVIDER,
                &b"LOCAL_BENCH_KEY"[..],
            ),
            (
                2,
                "tool_data",
                "seller/wallet",
                &b"LOCAL TEST-ONLY WALLET FORMAT"[..],
            ),
            (3, "tool_data", "seller/config", &config[..]),
            (
                4,
                "provider_credential",
                fixture::SECOND_PROVIDER,
                &b"LOCAL_BENCH_KEY"[..],
            ),
        ] {
            if two || shared || seq < 4 {
                side.secret(seq, kind, target, plaintext).await;
            }
        }
        let tls = TlsIdentity::generate().unwrap();
        let tls_hash = tls.spki_sha256();
        let seller_cert = tls.certificate_der();
        let mut seller = Seller::new(
            Identities {
                wallet: fixture::WALLET,
                wallet_address: fixture::SELLER_WALLET,
                miner: sign,
                tls_spki_sha256: tls_hash,
                parameters: fixture::PARAMETERS,
                verifier: fixture::VERIFIER,
                book: {
                    let models: Vec<String> = models.iter().map(|m| m.to_string()).collect();
                    Arc::new(move |hash: &[u8; 32]| {
                        let model = models
                            .iter()
                            .find(|m| <[u8; 32]>::from(Sha256::digest(m.as_bytes())) == *hash)?;
                        Some(book_of(model))
                    })
                },
                releases: fixture::RELEASES,
                platform: "tdx".into(),
            },
            Fees {
                rent_per_day: fixture::RENT_PER_DAY,
                payout: 3,
                invoice_report: 0,
                work: 4,
                deploy: fixture::DEAL_NETWORK_FEE
                    - 2
                    - 3
                    - 7
                    - tee_market_api::STREAM_TERMINAL_ROUTES,
            },
        )
        .unwrap();
        let now = chain_now();
        seller.check_clock(now * 1000, now).unwrap();
        let chain = Arc::new(LocalWalletAndStream::default());
        let mut registration = fixture::registration(now, now + 86400);
        registration["miner_pubkey"] = json!(hex::encode(sign));
        registration["tls_spki_sha256"] = json!(hex::encode(tls_hash));
        let mut startup = vec![
            ev(
                fixture::PARAMETERS,
                "tee.params.tuning",
                json!({"tuning":fixture::tuning()}),
            ),
            ev(
                fixture::PARAMETERS,
                "tee.params.market",
                json!({"market":fixture::market()}),
            ),
            ev(fixture::SELLER_WALLET, "tee.registration", registration),
        ];
        for m in &models {
            let hash = hex::encode(Sha256::digest(m.as_bytes()));
            startup.push(ev(
                book_of(m),
                "tee.book.created",
                json!({"model_hash":hash,"flags":0}),
            ));
        }
        chain.events.lock().unwrap().extend(startup);
        let clock = Arc::new(SellerTestClock::default());
        let runtime = Runtime::new(
            seller,
            side.socket.clone(),
            chain.clone(),
            tls,
            clock.clone(),
        )
        .unwrap();
        side.probed(&runtime, &pairs).await;
        let mut events = Vec::new();
        let mut deals = Vec::new();
        for spec in &specs {
            let deal = Deal {
                stream: spec.stream,
                model: spec.model.into(),
                miner: sign,
                tls_spki_sha256: tls_hash,
                keys: Keys::fresh(),
            };
            let mut deployed = fixture::deal_fields(deal.stream);
            deployed["miner_pubkey"] = json!(hex::encode(sign));
            deployed["tls_spki_sha256"] = json!(hex::encode(tls_hash));
            deployed["context_length"] = json!(spec.length);
            deployed["provider"] = json!(spec.provider);
            deployed["buyer_pubkey"] =
                json!(hex::encode(deal.keys.sign.verifying_key().to_bytes()));
            deployed["buyer_box_pubkey"] = json!(hex::encode(deal.keys.box_public));
            let mut opening = json!({"amount":spec.funds});
            if let Some(gross) = controlled.as_ref().and_then(|trace| trace.gross_opening) {
                opening["fixture_gross_opening"] = json!(gross);
            }
            events.extend([
                ev(
                    book_of(spec.model),
                    "tee.stream.deployed",
                    fixture::pack(&deployed),
                ),
                ev(deal.stream, "tee.stream.funded", opening),
            ]);
            deals.push(deal);
        }
        chain.events.lock().unwrap().extend(events);
        runtime.refresh().await.unwrap();
        // P16, C2: each deal's handover reaches the wallet and gives its buyer the
        // configured address.
        let handovers = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let found: Vec<WalletCall> = chain
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(_, c)| c.method == "handover")
                    .map(|(_, c)| c.clone())
                    .collect();
                if found.len() >= deals.len() {
                    return found;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(handovers.len(), deals.len());
        for handover in handovers {
            let deal = deals.iter().find(|d| d.stream == handover.to).unwrap();
            assert_eq!(deal.endpoint(&handover.body), Ok(address.to_string()));
            chain.events.lock().unwrap().push(ev(
                handover.to,
                "tee.stream.handover",
                handover.body.clone(),
            ));
        }
        runtime.refresh().await.unwrap();
        *chain.controlled.lock().unwrap() = controlled;
        let serving = runtime.clone();
        let mut side = side;
        side.tasks.push(tokio::spawn(async move {
            serving.serve(listener).await.unwrap();
        }));
        let MinerSide {
            provider,
            _temporary,
            _sockets,
            tasks,
            miner,
            tool,
            ..
        } = side;
        Self {
            provider,
            _temporary,
            _sockets,
            tasks,
            runtime,
            clock,
            chain,
            deals,
            buyer: buyer::client(tls_hash),
            address,
            sign,
            tool,
            miner,
            cert: seller_cert,
        }
    }
    fn request(&self, n: u64) -> reqwest::RequestBuilder {
        self.request_of(&self.deals[0], n)
    }
    fn request_of(&self, deal: &Deal, n: u64) -> reqwest::RequestBuilder {
        deal.request(&self.buyer, &self.address.to_string(), n)
    }
    async fn wait_call(&self, method: &str) -> WalletCall {
        self.wait_call_where(|call| call.method == method).await
    }
    async fn wait_call_where(&self, wanted: impl Fn(&WalletCall) -> bool) -> WalletCall {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(call) = self
                    .chain
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(_, c)| wanted(c))
                    .map(|(_, c)| c.clone())
                {
                    return call;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    }
    /// T §10.9: waits until no probe group runs, over two loops of the seller
    /// program, so it holds no claim: a claimed slot stays promised until its
    /// group's terminal outcome, and an extra request may take only a slot
    /// nobody claimed.
    async fn groups_ended(&self) {
        let running = |status: &Value| {
            status["profiles"].as_object().is_some_and(|profiles| {
                profiles.values().any(|profile| {
                    profile["probe"].as_object().is_some_and(|probes| {
                        probes
                            .values()
                            .any(|probe| probe.get("at") == Some(&Value::Null))
                    })
                })
            })
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut quiet = 0;
            while quiet < 2 {
                self.view_applied().await;
                let status: Value = self
                    .tool
                    .get("http://miner/v1/status")
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                quiet = if running(&status) { 0 } else { quiet + 1 };
            }
        })
        .await
        .unwrap();
    }
    /// Waits until the seller program's loop has applied what the chain shows now: it reads again
    /// only after it applied its last read.
    async fn view_applied(&self) {
        let reads = self.chain.reads.load(Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.chain.reads.load(Ordering::SeqCst) < reads + 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    async fn raw_tls(&self) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(self.cert.clone())).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(self.address).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
                tcp,
            )
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn buyer_tls13_seller_real_miner_unix_existing_https_dummy_to_wallet_invoice() {
    let h = SellerHarness::start().await;
    let body = br#"{ "model":"canonical", "messages":[], "stream":true }"#;
    let response = h.request(1).body(body.as_slice()).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let request_id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = response.bytes().await.unwrap();
    assert!(bytes.windows(12).any(|w| w == b"data: [DONE]"));
    let invoice = h.wait_call("invoice").await;
    assert_eq!(invoice.to, fixture::STREAM);
    assert_eq!(invoice.body["n"], 1);
    let cert = &invoice.body["cert"];
    let preimage = hex::decode(cert["preimage"].as_str().unwrap()).unwrap();
    assert_eq!(preimage.len(), 123);
    assert_eq!(&preimage[36..68], &fixture::context(fixture::STREAM, 1));
    assert_eq!(preimage[120], 1);
    assert_eq!(&preimage[100..104], &812u32.to_be_bytes());
    assert_eq!(&preimage[104..108], &500u32.to_be_bytes());
    let signature =
        Signature::from_slice(&hex::decode(cert["sig"].as_str().unwrap()).unwrap()).unwrap();
    VerifyingKey::from_bytes(&h.sign)
        .unwrap()
        .verify_strict(&Sha256::digest(&preimage), &signature)
        .unwrap();
    // Market P11: the seller program keeps the receipt with the invoice it sent; T §10.7: the
    // miner keeps no receipt that it sent to its seller program.
    let receipt = h
        .runtime
        .kept_receipt(&fixture::STREAM, 1)
        .expect("the seller program keeps the receipt");
    let receipt = verify_envelope(receipt, h.sign, b"tee-miner/v1/receipt\0").1;
    assert_eq!(receipt["request_id"], request_id);
    assert_eq!(receipt["request_sha256"], hex::encode(Sha256::digest(body)));
    assert_eq!(receipt["certified"], true);
    assert_eq!(receipt["tool"], "seller");
    let again = h
        .tool
        .get(format!("http://miner/v1/receipts/{request_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), 404);
    let calls = h.chain.calls.lock().unwrap();
    let invoices: Vec<_> = calls
        .iter()
        .filter(|(_, c)| c.method == "invoice")
        .collect();
    assert_eq!(invoices.len(), 1);
    assert!(
        calls.windows(2).all(|w| w[0].0 < w[1].0),
        "wallet ingress nonces strictly increase"
    );
}

/// P3, P10, P11: after reading the deals at start, the seller sends each
/// request to the profile named by its deal, including a pair with no prices.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seller_serves_the_same_model_from_the_provider_in_each_deal() {
    let providers = [fixture::PROVIDER, fixture::SECOND_PROVIDER];
    let specs = providers
        .into_iter()
        .zip([
            fixture::STREAM,
            fixture::stream_address(fixture::BOOK, 0x45),
        ])
        .map(|(provider, stream)| DealSpec {
            stream,
            model: "canonical",
            provider,
            length: 4096,
            funds: 1_000_000,
        })
        .collect();
    let h = SellerHarness::start_with(specs).await;
    for (provider, deal) in providers.into_iter().zip(&h.deals) {
        let response = h
            .request_of(deal, 1)
            .json(&json!({"model":"canonical","messages":[],"stream":true}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(response
            .bytes()
            .await
            .unwrap()
            .ends_with(b"data: [DONE]\n\n"));
        h.wait_call_where(|call| call.method == "invoice" && call.to == deal.stream)
            .await;
        let receipt = h.runtime.kept_receipt(&deal.stream, 1).unwrap();
        let receipt = verify_envelope(receipt, h.sign, b"tee-miner/v1/receipt\0").1;
        assert_eq!(receipt["profile"], provider);
    }
}

/// The seller program refuses a body with a duplicate field, also one nested in a message or
/// spelled with an escape, as `400 malformed`, so no such body reaches the miner; no canon rule
/// names a duplicate field in a buyer's request yet. It reads an escaped `max_tokens` as
/// `max_tokens`: "if the body sets `max_tokens`, it is at most the deal's `context_length` [...]
/// else `413`" (market P10). The bytes of a body it admits reach the miner unchanged: "forward
/// the bytes unchanged" (market P11), as the receipt's `request_sha256` shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seller_refuses_duplicate_fields_and_forwards_admitted_bytes_unchanged() {
    let h = SellerHarness::start().await;
    let seller_requests = || {
        h.miner
            .records
            .lock()
            .unwrap()
            .entries
            .values()
            .filter(|record| record.tool.as_deref() == Some("seller"))
            .count()
    };
    let before = seller_requests();
    for (body, status, code) in [
        (
            r#"{"model":"canonical","messages":[],"stream":true,"stream":false}"#,
            400,
            "malformed",
        ),
        (
            r#"{"model":"canonical","messages":[],"max_tokens":1,"max_tokens":16}"#,
            400,
            "malformed",
        ),
        (
            r#"{"model":"canonical","messages":[],"max_tokens":1,"max\u005ftokens":16}"#,
            400,
            "malformed",
        ),
        (
            r#"{"model":"canonical","messages":[{"role":"user","content":"a","content":"b"}]}"#,
            400,
            "malformed",
        ),
        (
            r#"{"model":"canonical","messages":[],"max_tokens":4097}"#,
            413,
            "too_large",
        ),
        (
            r#"{"model":"canonical","messages":[],"max\u005ftokens":4097}"#,
            413,
            "too_large",
        ),
    ] {
        assert_error(h.request(1).body(body).send().await.unwrap(), status, code).await;
    }
    assert_eq!(
        seller_requests(),
        before,
        "no refused body reached the miner"
    );
    let body =
        br#"{ "model":"canonical", "messages":[{"role":"user","content":"ab"}], "stream":true }"#;
    let response = h.request(1).body(body.as_slice()).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let request_id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    // One request reached the miner: one invoice, whose receipt the seller program keeps (market
    // P11); the miner keeps no receipt that it sent to its seller program (T §10.7).
    h.wait_call("invoice").await;
    let invoices = h
        .chain
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, c)| c.method == "invoice")
        .count();
    assert_eq!(invoices, 1);
    let receipt = h
        .runtime
        .kept_receipt(&fixture::STREAM, 1)
        .expect("the seller program keeps the receipt");
    let receipt = verify_envelope(receipt, h.sign, b"tee-miner/v1/receipt\0").1;
    assert_eq!(receipt["request_id"], request_id);
    assert_eq!(receipt["request_sha256"], hex::encode(Sha256::digest(body)));
    assert_eq!(seller_requests(), before);
}

/// C3, T §12.3: the prompt goes to the holder of the deal's TLS key alone, and its certificate is
/// one of this request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c3_only_the_deals_tls_key_gets_the_prompt_and_its_certificate_is_of_the_request() {
    let h = SellerHarness::start().await;
    let (deal, at) = (&h.deals[0], h.address.to_string());
    let body = json!({"model":"canonical","messages":[],"stream":true});
    let other = buyer::client([0x13; 32]);
    let refused = deal.request(&other, &at, 1).json(&body).send().await;
    assert!(refused.unwrap_err().is_connect());
    // Request 1 is unused, so nothing reached the seller program.
    let response = h.request(1).json(&body).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let stream = response.bytes().await.unwrap();
    assert!(String::from_utf8_lossy(&stream).contains("data: [DONE]"));
    assert_eq!(buyer::terminal_error(&stream), None);
    let invoice = h.wait_call("invoice").await;
    let cert = deal.certificate(1, &invoice.body["cert"]).unwrap();
    assert_eq!((cert.status, cert.code), (1, 200));
    assert_eq!([cert.input, cert.output, cert.cached], [812, 500, 0]);
}

/// C4, scenario 4.6: a seller that cannot serve before the first token loses the session's request
/// to another one, as request 1 of a deal there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c4_a_busy_or_failed_seller_moves_the_same_request_to_another_seller() {
    let (mut first, second) = tokio::join!(SellerHarness::start(), SellerHarness::start());
    let body = json!({"model":"canonical","messages":[],"stream":true});
    let wait = buyer::FIRST_TOKEN;
    let send = async |h: &SellerHarness, n| {
        let answer = buyer::first_token(h.request(n).json(&body), wait).await;
        let next = h.deals[0].after(n, &answer);
        (answer, next)
    };
    let busy = async |h: &SellerHarness| {
        let free = h.miner.slots.available_permits() as u32;
        h.miner
            .slots
            .clone()
            .acquire_many_owned(free)
            .await
            .unwrap()
    };
    let offers = [1, 2].map(|seller| buyer::offer(seller, 2_000_000, 4096));
    let call = async |n: [u64; 2]| {
        let sellers = offers.iter().collect();
        buyer::call(
            sellers,
            |left| left.first().copied(),
            |offer| match offer.seller_wallet[0] {
                1 => send(&first, n[0]),
                _ => send(&second, n[1]),
            },
        )
        .await
        .unwrap()
    };
    let slots = busy(&first).await;
    let (Answer::Tokens(mut stream, rest), None) = call([1, 1]).await else {
        panic!("no token of the second seller");
    };
    stream.extend_from_slice(&rest.bytes().await.unwrap());
    assert!(stream.ends_with(b"data: [DONE]\n\n"));
    assert_eq!(buyer::terminal_error(&stream), None);
    let invoice = second.wait_call("invoice").await;
    let cert = second.deals[0].certificate(1, &invoice.body["cert"]);
    assert_eq!(cert.unwrap().status, 1);
    // Without another seller the last error is the application's.
    let last = busy(&second).await;
    let (Answer::Error(429, error), Some(Next::Move)) = call([2, 2]).await else {
        panic!("not the second seller's error");
    };
    assert_eq!(second.deals[0].refusal(2, &error).unwrap().status, 3);
    drop((slots, last));
    let (closed, next) = send(&first, 2).await;
    assert!(matches!(closed, Answer::Error(410, _)));
    assert_eq!(next, Some(Next::NewDeal));
    first.provider.as_mut().unwrap().0.kill().unwrap();
    let (failed, next) = send(&first, 3).await;
    assert!(matches!(failed, Answer::Error(502, _)));
    assert_eq!(next, Some(Next::Move));
    first.clock.fail.store(true, Ordering::SeqCst);
    first.chain.clock_skew.store(BAD_SKEW, Ordering::SeqCst);
    first.view_applied().await;
    let (not_ready, next) = send(&first, 4).await;
    assert!(matches!(not_ready, Answer::Error(503, _)));
    assert_eq!(next, Some(Next::Move));
}

/// P12, P14, C5: a busy, a broken and a refused request give the buyer the certificate that the
/// seller program sends as `refusal`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c5_busy_broken_and_refused_requests_give_the_buyer_their_certificate() {
    let deal = DealSpec {
        stream: fixture::STREAM,
        model: "canonical",
        provider: fixture::PROVIDER,
        length: 4096,
        funds: 1_000_000,
    };
    let mut h = SellerHarness::start_with_chunks(vec![deal], 2000).await;
    let body = json!({"model":"canonical","messages":[],"stream":true});
    let slots = h.miner.slots.clone();
    let slots = slots.acquire_many_owned(h.miner.slots.available_permits() as u32);
    let slots = slots.await.unwrap();
    let response = h.request(1).json(&body).send().await.unwrap();
    let busy = assert_error(response, 429, "busy").await;
    drop(slots);
    let mut response = h.request(2).json(&body).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let mut stream = response.chunk().await.unwrap().unwrap().to_vec();
    h.provider.as_mut().unwrap().0.kill().unwrap();
    while let Some(chunk) = response.chunk().await.unwrap() {
        stream.extend_from_slice(&chunk);
    }
    let broken = buyer::terminal_error(&stream).unwrap();
    let response = h.request(3).json(&body).send().await.unwrap();
    let refused = assert_error(response, 502, "provider_error").await;
    for (n, error, status, code) in [(1, busy, 3, 429), (2, broken, 5, 502), (3, refused, 4, 502)] {
        let cert = h.deals[0].refusal(n, &error).unwrap();
        assert_eq!((cert.status, cert.code), (status, code));
        let sent = h
            .wait_call_where(|c| c.method == "refusal" && c.body["n"] == n)
            .await;
        assert_eq!(sent.body["cert"], error["error"]["metadata"]["certificate"]);
    }
}

/// G8, C10, P10, S3: the seller admits a request exactly when the stream's
/// actual balance less what its invoice keeps and its open admitted work
/// covers it; no other headroom is subtracted, and one unit less is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seller_g8_admits_exactly_the_requests_the_actual_balance_covers() {
    // L = 100: one request costs 204: reserve 200, commission 1 and payout 3.
    let deal = |account, funds| DealSpec {
        stream: fixture::stream_address(book_of("canonical"), account),
        model: "canonical",
        provider: profile_of("canonical"),
        length: 100,
        funds,
    };
    let h = SellerHarness::start_with(vec![deal(0x70, 204), deal(0x71, 203)]).await;
    let body = json!({"model":"canonical","messages":[],"stream":true});
    let response = h
        .request_of(&h.deals[0], 1)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    let response = h
        .request_of(&h.deals[1], 1)
        .json(&body)
        .send()
        .await
        .unwrap();
    buyer::own_answer(response, 402, "not_covered").await;
}

/// P14: the seller program's own answers; they send nothing to the chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p14_the_seller_programs_own_answers_send_nothing_to_the_chain() {
    // G8 with L = 100: one request costs 204: the funds cover exactly one request.
    let h = SellerHarness::start_with(vec![DealSpec {
        stream: fixture::STREAM,
        model: "canonical",
        provider: fixture::PROVIDER,
        length: 100,
        funds: 204,
    }])
    .await;
    let body = json!({"model":"canonical","messages":[],"stream":true});
    let stranger = |stream| Deal {
        stream,
        model: "canonical".into(),
        miner: h.sign,
        tls_spki_sha256: h.deals[0].tls_spki_sha256,
        keys: Keys::fresh(),
    };
    for (stream, code) in [
        ([0x99; 64], "unknown_deal"),
        (fixture::STREAM, "bad_signature"),
    ] {
        let request = h.request_of(&stranger(stream), 1).json(&body);
        buyer::own_answer(request.send().await.unwrap(), 401, code).await;
    }
    let large = json!({"model":"canonical","messages":[],"stream":true,"max_tokens":101});
    let answer = |n, body| h.request(n).json(body).send();
    buyer::own_answer(answer(1, &large).await.unwrap(), 413, "too_large").await;
    let response = answer(1, &body).await.unwrap();
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    buyer::own_answer(answer(1, &body).await.unwrap(), 410, "closed").await;
    buyer::own_answer(answer(2, &body).await.unwrap(), 402, "not_covered").await;
    h.chain.events.lock().unwrap().push(ev(
        fixture::STREAM,
        "tee.stream.closing",
        json!({"ends_at":chain_now() + 1200,"reason":0}),
    ));
    h.view_applied().await;
    buyer::own_answer(answer(2, &body).await.unwrap(), 410, "closed").await;
    h.clock.fail.store(true, Ordering::SeqCst);
    h.chain.clock_skew.store(BAD_SKEW, Ordering::SeqCst);
    h.view_applied().await;
    buyer::own_answer(answer(3, &body).await.unwrap(), 503, "not_ready").await;
    let calls = h.chain.calls.lock().unwrap();
    let sent: Vec<&str> = calls
        .iter()
        .filter(|(_, c)| c.to == fixture::STREAM && c.method != "handover")
        .map(|(_, c)| c.method.as_str())
        .collect();
    assert_eq!(sent, ["invoice"]);
}

/// P4, T §7.2: the evidence of `verify` passes the verifier core under the
/// stand's synthetic roots for the challenge's nonce alone, and states the keys
/// of this miner and of its seller program (T §10.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p4_the_evidence_of_verify_passes_the_verifier_core_for_its_nonce_alone() {
    use tee_miner_verifier::{verify_attestation, EvidenceEnvelope, VerificationContext};
    let h = SellerHarness::start().await;
    let now = chain_now();
    // The registration is due for its renewal, halfway between its times (P5).
    let mut registration = fixture::registration(now - 43_200, now + 43_200);
    registration["miner_pubkey"] = json!(hex::encode(h.sign));
    registration["tls_spki_sha256"] = json!(hex::encode(h.deals[0].tls_spki_sha256));
    h.chain.events.lock().unwrap().push(ev(
        fixture::SELLER_WALLET,
        "tee.registration",
        registration,
    ));
    assert_eq!(h.wait_call("challenge").await.to, fixture::VERIFIER);
    let nonce = [0x5a; 32];
    h.chain.events.lock().unwrap().push(ev(
        fixture::VERIFIER,
        "tee.challenge",
        json!({"caller":hex::encode(fixture::SELLER_WALLET),"nonce":hex::encode(nonce),
            "expires_at":now + 600}),
    ));
    let verify = h.wait_call("verify").await;
    assert_eq!(verify.to, fixture::VERIFIER);
    let evidence: EvidenceEnvelope =
        serde_json::from_value(verify.body["evidence"].clone()).unwrap();
    let release = [0xab; 32];
    let check = |evidence: &EvidenceEnvelope, expected_nonce| {
        verify_attestation(
            evidence,
            &super::synthetic_snp::collateral(),
            &super::synthetic_snp::policy(release),
            &VerificationContext {
                now_seconds: super::synthetic_snp::NOW,
                expected_nonce,
            },
        )
    };
    let tee = check(&evidence, nonce).unwrap();
    assert_eq!(tee.release_id, release);
    assert_eq!(tee.miner_pubkey, h.sign);
    let keys = &tee.tool_keys["seller"];
    assert_eq!(keys["wallet_ed25519"], fixture::WALLET);
    assert_eq!(keys["tls_spki_sha256"], h.deals[0].tls_spki_sha256);
    assert!(check(&evidence, [0x5b; 32]).is_err());
    let mut replayed = evidence.clone();
    replayed.nonce = [0x5b; 32];
    assert!(check(&replayed, [0x5b; 32]).is_err());
}

/// T §6.2, §10.13, M K3: the real seller program opens the exact `measurements` of its registered
/// release from the admitted event's linked `code_store.add` input and installs the local opening,
/// with the config's raw collateral, in the miner over its socket; the miner accepts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_13_the_seller_program_installs_its_local_opening_in_the_miner() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let h = SellerHarness::start().await;
    let release = [9u8; 32];
    let measurements = br#"{"os_images":[],"uki":[]}"#;
    let data = |out: &mut Vec<u8>, bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    };
    let mut args = vec![0x11; 64];
    data(&mut args, b"{}");
    args.extend_from_slice(&1u32.to_le_bytes());
    args.push(1);
    args.extend_from_slice(&release);
    data(&mut args, measurements);
    data(&mut args, b"[]");
    // X27: no adapter digests.
    args.extend_from_slice(&0u32.to_le_bytes());
    let mut input = Vec::new();
    data(&mut input, &args);
    h.chain.events.lock().unwrap().push(ev(
        fixture::RELEASES,
        "tee.release.admitted",
        json!({"release_id":hex::encode(release),"platform":"tdx",
            "measurements_sha256":hex::encode(Sha256::digest(measurements)),
            "input":hex::encode(input)}),
    ));
    let opening = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(opening) = h.miner.local_opening() {
                return opening;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the seller program installs its local opening");
    let collateral = serde_json::to_vec(&super::synthetic_snp::collateral()).unwrap();
    assert_eq!(
        opening.parts(),
        (
            hex::encode(release).as_str(),
            STANDARD.encode(measurements).as_str(),
            STANDARD.encode(collateral).as_str()
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_runtime_declares_generated_tls_and_wallet_keys_and_p3_new_tls_is_fresh() {
    let a = TlsIdentity::generate().unwrap();
    let b = TlsIdentity::generate().unwrap();
    assert_ne!(a.spki_sha256(), b.spki_sha256());
    let h = SellerHarness::start().await;
    let status: Value = h
        .tool
        .get("http://miner/v1/status")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tool = &status["key_manifest"]["tools"]["seller"];
    assert_eq!(tool["wallet_ed25519"], hex::encode(fixture::WALLET));
    assert_eq!(tool["tls_spki_sha256"].as_str().unwrap().len(), 64);
    let response = h
        .request(1)
        .json(&json!({"model":"canonical","stream":true,"messages":[]}))
        .send()
        .await
        .unwrap();
    let info = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .unwrap();
    let (_, certificate) =
        x509_parser::parse_x509_certificate(info.peer_certificate().unwrap()).unwrap();
    assert_eq!(
        tool["tls_spki_sha256"],
        hex::encode(Sha256::digest(certificate.tbs_certificate.subject_pki.raw))
    );
    response.bytes().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p9_tls12_and_plaintext_are_rejected_and_pipelined_requests_are_sequential() {
    let h = SellerHarness::start().await;
    let old = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .max_tls_version(reqwest::tls::Version::TLS_1_2)
        .build()
        .unwrap();
    assert!(old
        .post(format!("https://{}/v1/chat/completions", h.address))
        .body("{}")
        .send()
        .await
        .is_err());
    let mut plain = tokio::net::TcpStream::connect(h.address).await.unwrap();
    plain
        .write_all(
            b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await
        .unwrap();
    let mut bytes = vec![];
    let _ = tokio::time::timeout(Duration::from_secs(2), plain.read_to_end(&mut bytes))
        .await
        .unwrap();
    assert!(!bytes.starts_with(b"HTTP/1.1 200"));
    let mut tls = h.raw_tls().await;
    let body = r#"{"model":"canonical","messages":[],"stream":true}"#;
    let request=format!("POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nTee-Deal: {}\r\nTee-Request: 1\r\nTee-Sig: {}\r\n\r\n{}",body.len(),hex::encode(fixture::STREAM),h.deals[0].signature(),body);
    // P9: one request at a time per connection. The pipelined repeat is read
    // only after the first response ended; it reuses `n`, so it is refused.
    let last = request.replacen(
        "Host: localhost\r\n",
        "Host: localhost\r\nConnection: close\r\n",
        1,
    );
    tls.write_all(format!("{request}{last}").as_bytes())
        .await
        .unwrap();
    let mut bytes = vec![];
    let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut bytes))
        .await
        .unwrap();
    let starts: Vec<usize> = bytes
        .windows(9)
        .enumerate()
        .filter(|(_, w)| *w == b"HTTP/1.1 ")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(starts.len(), 2, "both requests are answered in turn");
    assert!(bytes.starts_with(b"HTTP/1.1 200"));
    assert!(
        bytes[..starts[1]].ends_with(b"\r\n0\r\n\r\n"),
        "the first response ended first"
    );
    assert!(bytes[starts[1]..].starts_with(b"HTTP/1.1 410"));
}

#[tokio::test]
async fn p9_tls_handshake_request_head_and_request_body_have_independent_time_bounds() {
    let h = SellerHarness::start().await;
    let mut handshake = tokio::net::TcpStream::connect(h.address).await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    let mut bytes = vec![];
    let _ = handshake.read_to_end(&mut bytes).await;
    assert!(bytes.is_empty());
    tokio::time::resume();
    for body_stage in [false, true] {
        let mut tls = h.raw_tls().await;
        if body_stage {
            tls.write_all(b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\n\r\n{").await.unwrap();
        } else {
            tls.write_all(b"POST /v1/chat/completions HTTP/1.1\r\nHost:")
                .await
                .unwrap();
        }
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        let mut bytes = vec![];
        let _ = tls.read_to_end(&mut bytes).await;
        assert!(
            bytes.is_empty(),
            "late request closes without HTTP response"
        );
        tokio::time::resume();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p12_buyer_disconnect_keeps_draining_real_provider_and_invoices() {
    let h = SellerHarness::start().await;
    let response = h
        .request(1)
        .json(&json!({"model":"canonical","messages":[],"stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    drop(response);
    let invoice = h.wait_call("invoice").await;
    assert_eq!(invoice.body["n"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p13_chain_reads_set_the_guest_clock_and_a_failed_setting_stops_admission_and_offers() {
    let h = SellerHarness::start().await;
    h.chain.calls.lock().unwrap().clear();
    // P13: a newer block that the guest clock cannot be set to.
    h.clock.fail.store(true, Ordering::SeqCst);
    h.chain.clock_skew.store(BAD_SKEW, Ordering::SeqCst);
    assert!(h.runtime.refresh().await.is_err());
    assert_error(
        h.request(1)
            .json(&json!({"model":"canonical","stream":true}))
            .send()
            .await
            .unwrap(),
        503,
        "not_ready",
    )
    .await;
    // P8: the guest clock is not set, so no offer is sent.
    assert!(!h
        .chain
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|(_, c)| c.method == "sell"));
    // The next read sets the guest clock forward, and a later read of an
    // older block never sets it back.
    h.clock.fail.store(false, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    let ahead = || h.clock.now_ms() >= (chain_now() + BAD_SKEW as u64 - 1) * 1000;
    assert!(ahead());
    h.chain.clock_skew.store(0, Ordering::SeqCst);
    h.runtime.refresh().await.unwrap();
    assert!(ahead());
    let response = h
        .request(1)
        .json(&json!({"model":"canonical","stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    h.clock.fail.store(true, Ordering::SeqCst);
    h.chain.clock_skew.store(2 * BAD_SKEW, Ordering::SeqCst);
    // The failed setting comes before the certificate can go out.
    assert!(h.runtime.refresh().await.is_err());
    response.bytes().await.unwrap();
    // P13: after the first setting, a failed one stops admission and offers,
    // not the invoice.
    let invoice = h.wait_call("invoice").await;
    assert_eq!(invoice.body["n"], 1);
    assert!(h.chain.block_reads.load(Ordering::SeqCst) > 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p14_busy_has_status3_certificate_with_a_receipt_and_sends_refusal_after_answer() {
    let h = SellerHarness::start().await;
    let slots = h
        .miner
        .slots
        .clone()
        .acquire_many_owned(h.miner.slots.available_permits() as u32)
        .await
        .unwrap();
    let response = h
        .request(1)
        .json(&json!({"model":"canonical","messages":[],"stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 429);
    let request_id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["code"], "busy");
    assert!(!body["error"]["message"].as_str().unwrap().is_empty());
    let cert = &body["error"]["metadata"]["certificate"];
    let pre = hex::decode(cert["preimage"].as_str().unwrap()).unwrap();
    assert_eq!(pre[120], 3);
    let refusal = h.wait_call("refusal").await;
    assert_eq!(&refusal.body["cert"], cert);
    let receipt = h
        .runtime
        .kept_receipt(&fixture::STREAM, 1)
        .expect("the seller program keeps the busy receipt");
    let receipt = verify_envelope(receipt, h.sign, b"tee-miner/v1/receipt\0").1;
    assert_eq!(receipt["request_id"], request_id);
    assert_eq!(&receipt["certificate"], cert);
    assert_eq!(receipt["certified"], false);
    let receipt_url = format!("http://miner/v1/receipts/{request_id}");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let reply = h.tool.get(&receipt_url).send().await.unwrap();
            if reply.status() == 404 {
                break;
            }
            assert_eq!(reply.status(), 200);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the stored certificate lets the seller delete the receipt");
    let state: Value = h
        .tool
        .get("http://miner/v1/tool/state")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(state["unsent"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| { item["n"] == 1 && item["method"] == "refusal" && &item["cert"] == cert }));
    assert!(!h
        .chain
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|(_, c)| c.method == "invoice"));
    drop(slots);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p10_request_chain_io_uses_only_background_funds() {
    let trace = Arc::new(ControlledChain::new());
    let h = SellerHarness::start_with_chain(
        vec![DealSpec {
            stream: fixture::STREAM,
            model: "canonical",
            provider: fixture::PROVIDER,
            length: 4096,
            funds: 1_000_000,
        }],
        8,
        Some(trace.clone()),
    )
    .await;
    trace.waiting_at(1).await;
    let stream = fixture::stream_address(fixture::BOOK, 0x44);
    let mut data = fixture::deal_fields(stream);
    data["miner_pubkey"] = json!(hex::encode(h.sign));
    data["tls_spki_sha256"] = json!(hex::encode(h.deals[0].tls_spki_sha256));
    data["context_length"] = json!(4096);
    let events = vec![
        ev(fixture::BOOK, "tee.stream.deployed", fixture::pack(&data)),
        ev(stream, "tee.stream.funded", json!({"amount":1_000_000})),
        ev(stream, "tee.stream.handover", fixture::handover()),
    ];
    // These are reached facts of the local chain double. The account opening
    // would be funded if queried, but the background has not observed it.
    // The point lookup exposes only the two events of P10. In particular it
    // cannot deliver a funding event that belongs to the event view.
    h.chain.execute(&events);
    *h.chain.lookup.lock().unwrap() = vec![events[0].clone(), events[2].clone()];

    let harness = &h;
    let exchange = |address, n: u64| async move {
        let response = harness
            .buyer
            .post(format!("https://{}/v1/chat/completions", h.address))
            .header("Tee-Deal", hex::encode(address))
            .header("Tee-Request", n.to_string())
            .header("Tee-Sig", fixture::signature(address))
            .json(&json!({"model":"canonical","max_tokens":4096,"stream":true,"messages":[]}))
            .send()
            .await
            .unwrap_or_else(|error| panic!("MK-07 INCONCLUSIVE: buyer TLS request {n}: {error}"));
        let status = response.status().as_u16();
        let body = response
            .bytes()
            .await
            .unwrap_or_else(|error| panic!("MK-07 INCONCLUSIVE: buyer response {n}: {error}"));
        (status, body)
    };

    let mut failures = Vec::new();
    // A failed N01 or N02 can install coverage on the request path, so the
    // background coverage premise of a P01 pass no longer holds in this run.
    // A forbidden effect of P01 stays a product failure.
    let mut contaminated = false;
    let mut check = |case, result: Result<(), String>| {
        if let Err(counterexample) = result {
            eprintln!("{case} FAIL_PRODUCT: {counterexample}");
            failures.push(case);
        }
    };
    let mut at = 0;
    for (case, n, missing) in [("MK-07.N01", 1, Some(stream)), ("MK-07.N02", 2, None)] {
        let (status, body) = exchange(stream, n).await;
        if status == 200 && body.ends_with(b"data: [DONE]\n\n") {
            h.wait_call_where(|call| {
                call.to == stream && call.method == "invoice" && call.body["n"] == n
            })
            .await;
        }
        let end = trace.cut();
        let (calls, terminal) = trace.request_between(at..end, stream, n);
        at = end;
        let reads = p10_reads(&calls, missing);
        let uncovered = p10_uncovered(
            status,
            &body,
            terminal || h.runtime.kept_receipt(&stream, n).is_some(),
        );
        if reads.is_err() || uncovered.is_err() {
            contaminated = true;
        }
        check(case, reads);
        check(case, uncovered);
        println!("{case} observed n={n}, status={status}, request chain I/O={calls:?}");
    }

    trace.supply(ChainUpdate {
        block_time_ms: chain_now() * 1000,
        events,
    });
    trace.waiting_at(2).await;
    let background_balance =
        trace.calls.lock().unwrap()[at..].contains(&(true, ChainIo::Balance(stream)));
    assert!(
        background_balance,
        "MK-07.P01 INCONCLUSIVE: no balance read after background handover and funding"
    );

    // Dispatch the original, observed B4 handover before admitting n=3.
    // The full interval after background release still retains any other write.
    h.wait_call_where(|call| call.to == stream && call.method == "handover")
        .await;
    let n3_at = trace.cut();
    let (background_writes, late_terminal) = trace.request_between(at..n3_at, stream, 1);
    check(
        "MK-07.P01",
        p10_reads(
            &background_writes
                .iter()
                .filter(|op| !matches!(op, ChainIo::WalletWrite(..)))
                .cloned()
                .collect::<Vec<_>>(),
            None,
        ),
    );
    let observed_writes: Vec<_> = background_writes
        .into_iter()
        .filter(|call| matches!(call, ChainIo::WalletWrite(..)))
        .collect();
    let expected_handover = ChainIo::WalletWrite(stream, "handover".into(), None);
    if observed_writes != [expected_handover] || late_terminal {
        check(
            "MK-07.P01",
            Err(format!(
                "unexpected writes before n=3: {observed_writes:?}, late n=1={late_terminal}"
            )),
        );
    }
    let (status, body) = exchange(stream, 3).await;
    if status == 200 && body.ends_with(b"data: [DONE]\n\n") {
        let invoice = h
            .wait_call_where(|call| {
                call.to == stream && call.method == "invoice" && call.body["n"] == 3
            })
            .await;
        assert_eq!(invoice.body["n"], 3);
    } else {
        check(
            "MK-07.P01",
            Err(format!("funded request n=3: HTTP {status}, body={body:?}")),
        );
    }

    let skew_at = trace.cut();
    let (calls, terminal) = trace.request_between(n3_at..skew_at, stream, 3);
    check("MK-07.P01", p10_reads(&calls, None));
    if !terminal {
        check(
            "MK-07.P01",
            Err("n=3 terminal write was not observed".into()),
        );
    }

    // Preserve the original P13 refusal, with no background race on the
    // injected clock-setting failure.
    h.chain.lookup.lock().unwrap().clear();
    h.clock.fail.store(true, Ordering::SeqCst);
    h.chain.clock_skew.store(BAD_SKEW, Ordering::SeqCst);
    let unknown = [0x45; 64];
    let settings = h.clock.settings.lock().unwrap().len();
    let (status, body) = exchange(unknown, 1).await;
    let after_reply = trace.cut();
    let (calls, terminal) = trace.request_between(skew_at..after_reply, unknown, 1);
    check("MK-07.N03", p10_reads(&calls, Some(unknown)));
    let clock = h.clock.settings.lock().unwrap()[settings..].to_vec();
    let clock_inconclusive = clock.len() != 1 || clock[0].1;
    if clock_inconclusive {
        eprintln!("MK-07.N03 INCONCLUSIVE: no joined failed clock setting: {clock:?}");
    } else {
        check(
            "MK-07.N03",
            p10_refusal(
                status,
                &body,
                terminal || h.runtime.kept_receipt(&unknown, 1).is_some(),
                503,
                "not_ready",
            ),
        );
    }
    h.stop_tasks().await;
    let (late, terminal) = trace.request_between(after_reply..trace.cut(), unknown, 1);
    check("MK-07.N03", p10_reads(&late, None));
    if terminal {
        check(
            "MK-07.N03",
            Err("late terminal dispatch for refused request".into()),
        );
    }
    if clock_inconclusive {
        failures.push("MK-07.N03");
    }
    if contaminated {
        eprintln!("MK-07.P01 INCONCLUSIVE: N01/N02 failed in this run, so n=3 coverage may come from the request path");
        failures.push("MK-07.P01");
    }
    println!(
        "MK-07 trace stages at terminal cut: {:?}",
        trace.stages.lock().unwrap()
    );
    assert!(failures.is_empty(), "P10 failed cases: {failures:?}");
}

/// G3/G8 neighboring amounts on an already observed deal. A native credit
/// exists at both requests, but is visible to the seller only at the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p10_known_deal_uses_last_background_balance() {
    // Protected close 10,001 + 40,004 (`invoice_keep`: payout and the four
    // terminal routes), G3 maximum 200, commission 1, injected payout 3.
    // Supply the two gross openings from these inputs.
    let trace = Arc::new(ControlledChain {
        gross_opening: Some(50_208),
        ..ControlledChain::new()
    });
    let h = SellerHarness::start_with_chain(
        vec![DealSpec {
            stream: fixture::STREAM,
            model: "canonical",
            provider: fixture::PROVIDER,
            length: 100,
            funds: 203,
        }],
        8,
        Some(trace.clone()),
    )
    .await;
    trace.waiting_at(1).await;
    let credit = ev(fixture::STREAM, "tee.stream.funded", json!({"amount":1}));
    h.chain.execute(std::slice::from_ref(&credit));

    let send = || {
        h.request(1)
            .json(&json!({"model":"canonical","max_tokens":100,"stream":true,"messages":[]}))
    };
    let at = trace.cut();
    let response = send().send().await.unwrap();
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap();
    let denied_at = trace.cut();
    let (calls, terminal) = trace.request_between(at..denied_at, fixture::STREAM, 1);
    p10_reads(&calls, None)
        .and_then(|_| {
            p10_uncovered(
                status,
                &body,
                terminal || h.runtime.kept_receipt(&fixture::STREAM, 1).is_some(),
            )
        })
        .unwrap_or_else(|e| panic!("MK-07.B01 FAIL_PRODUCT: one unit short in background: {e}"));
    trace.supply(ChainUpdate {
        block_time_ms: chain_now() * 1000,
        events: vec![credit],
    });
    trace.waiting_at(2).await;
    let at = trace.cut();
    let (gap, terminal) = trace.request_between(denied_at..at, fixture::STREAM, 1);
    assert!(
        !terminal,
        "MK-07.B01 FAIL_PRODUCT: terminal dispatch before repeat n=1"
    );
    p10_reads(&gap, None).unwrap_or_else(|e| panic!("MK-07.B01 FAIL_PRODUCT: {e}"));
    // The definitively unadmitted request did not consume n=1.
    let response = send().send().await.unwrap();
    let status = response.status().as_u16();
    assert_eq!(
        status, 200,
        "MK-07.B01 FAIL_PRODUCT: exact background coverage"
    );
    let id = response
        .headers()
        .get("miner-request-id")
        .and_then(|id| id.to_str().ok())
        .expect("MK-07.B01 INCONCLUSIVE: no miner request id for the covered call")
        .to_owned();
    let original = h
        .miner
        .records
        .lock()
        .unwrap()
        .entries
        .get(&id)
        .expect("MK-07.B01 INCONCLUSIVE: covered original receipt unavailable")
        .result
        .clone();
    let body = response.bytes().await.unwrap();
    assert!(
        body.ends_with(b"data: [DONE]\n\n"),
        "MK-07.B01 FAIL_PRODUCT: {body:?}"
    );
    let invoice = h
        .wait_call_where(|call| {
            call.to == fixture::STREAM && call.method == "invoice" && call.body["n"] == 1
        })
        .await;
    let envelope = original.borrow();
    let envelope = serde_json::to_value(
        envelope
            .as_ref()
            .expect("MK-07.B01 INCONCLUSIVE: original receipt did not end before invoice"),
    )
    .unwrap();
    let receipt = verify_envelope(envelope, h.sign, b"tee-miner/v1/receipt\0").1;
    assert_eq!(receipt["request_id"], id);
    assert_eq!(
        receipt["certificate"], invoice.body["cert"],
        "MK-07.B01 FAIL_PRODUCT: n=1 invoice does not match the covered original receipt"
    );
    h.stop_tasks().await;
    let (calls, terminal) = trace.request_between(at..trace.cut(), fixture::STREAM, 1);
    assert!(
        terminal,
        "MK-07.B01 INCONCLUSIVE: n=1 invoice dispatch missing"
    );
    p10_reads(&calls, None).unwrap_or_else(|e| panic!("MK-07.B01 FAIL_PRODUCT: {e}"));
}

/// Step 12's unclaimed activation and status-triggered dispatch witnesses.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p8_activation_and_status_without_a_live_claim() {
    const MODEL: &str = "deepseek/deepseek-chat-v3.1";
    let provider = Arc::new(router::Provider::default());
    let failure = || {
        vec![
            router::Step::Head(500, "application/json"),
            router::Step::Bytes(br#"{"error":{"message":"scripted provider failure"}}"#.to_vec()),
        ]
    };
    provider.probe_script(MODEL, failure());
    let mut side = MinerSide::scripted(provider.clone()).await;
    side.bind(&owner_binding::signed_operator_request(
        &side.owner,
        &side.status,
    ))
    .await;
    let config = serde_json::to_vec(&fixture::config()).unwrap();
    side.secret(1, "tool_data", "seller/config", &config).await;
    side.secret(
        2,
        "provider_credential",
        fixture::PROVIDER,
        b"LOCAL_BENCH_KEY",
    )
    .await;
    let probe_label = format!("probe:{MODEL}");
    let get_status = async |client: &reqwest::Client| {
        client
            .get("http://miner/v1/status")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let ended = provider
        .observe(|| provider.completion(0, &probe_label))
        .await;
    if ended.is_none() {
        // TM-17.N01 at activation: no live seller claim, so no dispatch.
        assert_eq!(
            provider.probe_count(),
            0,
            "TM-17.N01 FAIL_PRODUCT: activation probe dispatched without a live seller claim"
        );
        let trigger = get_status(side.seller_tool()).await;
        let dispatched = provider
            .observe(|| (provider.probe_count() > 0).then_some(()))
            .await;
        assert_eq!(
            dispatched,
            None,
            "TM-17.N01 FAIL_PRODUCT: status-triggered provider dispatch without any claim, status={trigger}"
        );
        assert!(
            trigger["profiles"][fixture::PROVIDER]["probe"].is_null(),
            "TM-17.N01 FAIL_PRODUCT: probe group started without a live seller claim: {trigger}"
        );
        return;
    }
    assert_eq!(
        ended,
        Some(true),
        "TM-17.R01 INCONCLUSIVE: no completed predecessor at provider"
    );
    let published = async |side: &mut MinerSide, id: Option<&str>| {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                side.read_status().await;
                let entry = &side.status["profiles"][fixture::PROVIDER]["probe"]["canonical"];
                if entry["request_id"]
                    .as_str()
                    .is_some_and(|got| id.is_none_or(|id| got == id))
                {
                    return entry.clone();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("TM-17.R01 INCONCLUSIVE: provider finished, public member missing")
        })
    };
    eprintln!("TM-17.N01 FAIL_PRODUCT: first activation dispatched and completed at provider without a seller reservation or any seller trigger");
    let previous = published(&mut side, None).await;
    let previous = previous["request_id"].as_str().unwrap();
    let get_receipt = async |client: &reqwest::Client, id: &str, sign| {
        let response = client
            .get(format!("http://miner/v1/receipts/{id}"))
            .send()
            .await
            .unwrap();
        let envelope = response.error_for_status().unwrap().json().await.unwrap();
        verify_envelope(envelope, sign, b"tee-miner/v1/receipt\0").1
    };
    let receipt = get_receipt(side.seller_tool(), previous, side.sign()).await;
    let cert = request_certificate(&receipt["certificate"], side.sign());
    assert_eq!(
        (cert.status, cert.code),
        (2, 500),
        "TM-17.R01 FAIL_TEST: predecessor"
    );
    assert_eq!(
        provider.probe_count(),
        1,
        "TM-17.R01 FAIL_TEST: competing trigger in fixture"
    );

    let profile = side.miner.profile(fixture::PROVIDER).unwrap();
    let probe_at_dispatch = Arc::new(std::sync::OnceLock::new());
    let capture = probe_at_dispatch.clone();
    let profile = Arc::downgrade(&profile);
    let mut held = vec![
        router::Step::Observe(Arc::new(move || {
            let profile = profile.upgrade().unwrap();
            let claim = profile
                .probe
                .lock()
                .unwrap()
                .claims
                .get("canonical")
                .copied();
            let _ = capture.set(claim);
        })),
        router::Step::Signal("p8-recovery-dispatched"),
        router::Step::Wait("p8-recovery"),
    ];
    held.extend(failure());
    provider.probe_script(MODEL, held);
    let completions = provider.completion_count();
    let trigger = get_status(side.seller_tool()).await;
    println!("TM-17.N01 trigger=GET /v1/status on seller Unix socket, previous={previous}");
    let dispatched = provider
        .observe(|| provider.signalled("p8-recovery-dispatched").then_some(()))
        .await;
    assert!(
        dispatched.is_some(),
        "TM-17.R01 INCONCLUSIVE: no lawful failed recovery predecessor and no dispatch from the unclaimed status trigger; activation member={previous}, trigger={trigger}"
    );
    let member = {
        let records = side.miner.records.lock().unwrap();
        let ids: Vec<_> = records
            .entries
            .keys()
            .filter(|id| id.as_str() != previous)
            .cloned()
            .collect();
        assert_eq!(
            ids.len(),
            1,
            "TM-17.R01 INCONCLUSIVE: cannot join provider dispatch to a unique admission: {ids:?}"
        );
        ids[0].clone()
    };

    // The response is still held at the provider. A second real trigger must
    // preserve that admission. Distinct admissions are counted again after
    // the provider and the original member both finish.
    if probe_at_dispatch.get() == Some(&None) {
        eprintln!("TM-17.N01 FAIL_PRODUCT: status-triggered provider dispatch without any claim, preceding activation member={previous}, dispatched member={member}, status={trigger}");
    }
    println!("TM-17.R01 INCONCLUSIVE: the activation member {previous} cannot supply an authorized failed recovery predecessor");
    let profile = side.miner.profile(fixture::PROVIDER).unwrap();
    let retained = profile.probe.lock().unwrap().kept.get("canonical").cloned();
    let _previous_receipt = get_receipt(side.seller_tool(), previous, side.sign()).await;
    let second = get_status(side.seller_tool()).await;
    let pending = &second["profiles"][fixture::PROVIDER]["probe"]["canonical"];
    assert_eq!(
        pending["ok"], false,
        "TM-17.R01 FAIL_PRODUCT: pending member {member} represented as passed: {pending}"
    );
    assert_eq!(profile.probe.lock().unwrap().kept.get("canonical").cloned(), retained,
        "TM-17.N01 FAIL_PRODUCT: second status changed the retained predecessor while the original member is pending");
    assert_eq!(provider.completion(completions, &probe_label), None);
    provider.release("p8-recovery");
    assert_eq!(
        provider
            .observe(|| provider.completion(completions, &probe_label))
            .await,
        Some(true),
        "TM-17.R01 INCONCLUSIVE: provider terminal transcript missing"
    );
    let receipt = get_receipt(side.seller_tool(), &member, side.sign()).await;
    let certificate = request_certificate(&receipt["certificate"], side.sign());
    assert_eq!(
        receipt["request_id"], member,
        "TM-17.R01 FAIL_PRODUCT: receipt identity"
    );
    assert_eq!(
        (certificate.status, certificate.code, certificate.context),
        (2, 500, [0; 32]),
        "TM-17.R01 FAIL_PRODUCT: terminal certificate for {member}"
    );
    assert_eq!(u64::from(certificate.first_token_ms), 0);
    let public = published(&mut side, Some(&member)).await;
    failed_recovery(&public, previous, &member, certificate.first_token_ms)
        .unwrap_or_else(|e| panic!("TM-17.R01 FAIL_PRODUCT: {e}"));
    let dispatched = provider.probe_count();
    assert_eq!(
        dispatched, 2,
        "TM-17.R01 FAIL_PRODUCT: second status dispatched a duplicate: {dispatched}"
    );
    assert_eq!(
        &certificate.model_hash[..],
        &Sha256::digest("canonical")[..]
    );
    assert!(
        receipt["tool"].is_null(),
        "TM-17.N01 FAIL_PRODUCT: probe receipt attributes a tool: {receipt}"
    );
    assert_eq!(
        profile.probe.lock().unwrap().kept.get("canonical").unwrap(),
        std::slice::from_ref(&member)
    );
    assert!(
        !side
            .miner
            .records
            .lock()
            .unwrap()
            .entries
            .keys()
            .any(|id| id != previous && id != &member),
        "TM-17.N01 FAIL_PRODUCT: another member admitted during the original trigger"
    );
    let live = probe_at_dispatch.get().copied();
    if live == Some(None) {
        panic!(
            "TM-17.N01 FAIL_PRODUCT: dispatch without a live claim; preceding={previous}, member={member}, trigger={:?}, claim_at_dispatch={live:?}, provider=500 complete, receipt_status=2, public={public}",
            trigger["profiles"][fixture::PROVIDER]["probe"]["canonical"]
        );
    }
    panic!("TM-17.N01 FAIL_PRODUCT: first activation dispatched and completed at provider without a seller reservation or any seller trigger; preceding={previous}, dispatch_claim={live:?}");
}

/// Step 12: drive the real seller's refresh explicitly so that no
/// background status read can supply the tested recovery trigger.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn p8_lawful_recovery_needs_a_live_seller_claim() {
    const MODEL: &str = "canonical";
    const UPSTREAM_MODEL: &str = "deepseek/deepseek-chat-v3.1";
    let provider = Arc::new(router::Provider::default());
    let mut side = MinerSide::scripted(provider.clone()).await;
    let sign = side.sign();
    side.bind(&owner_binding::signed_operator_request(
        &side.owner,
        &side.status,
    ))
    .await;
    let profile = side.miner.profile(fixture::PROVIDER).unwrap();
    let trace = Arc::new(Mutex::new(Vec::<Value>::new()));
    // When armed, the next forwarded claim first takes every free local
    // slot: the seller's status read showed headroom, the core has none.
    let exhaust = Arc::new(Mutex::new(None::<tokio::sync::OwnedSemaphorePermit>));
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tool = side.seller_tool().clone();
    let proxy = {
        let trace = trace.clone();
        let (slots, exhaust, armed) = (side.miner.slots.clone(), exhaust.clone(), armed.clone());
        axum::Router::new().fallback(move |request: axum::extract::Request| {
            let (tool, trace) = (tool.clone(), trace.clone());
            let (slots, exhaust, armed) = (slots.clone(), exhaust.clone(), armed.clone());
            async move {
                let (parts, body) = request.into_parts();
                let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let path = parts.uri.path();
                let claim = (path == "/v1/tool/admitted")
                    .then(|| serde_json::from_slice::<Value>(&bytes).ok())
                    .flatten()
                    .and_then(|v| v.get("probe_claim").cloned());
                if path == "/v1/status" || claim.is_some() {
                    trace
                        .lock()
                        .unwrap()
                        .push(json!({"path":path,"claim":claim}));
                }
                if claim.is_some() && armed.swap(false, Ordering::SeqCst) {
                    let free = u32::try_from(slots.available_permits()).unwrap();
                    *exhaust.lock().unwrap() = Some(slots.try_acquire_many_owned(free).unwrap());
                }
                let reply = tool
                    .request(parts.method, format!("http://miner{}", parts.uri))
                    .headers(parts.headers)
                    .body(bytes)
                    .send()
                    .await
                    .unwrap();
                let mut out = http::Response::builder().status(reply.status());
                for (name, value) in reply.headers() {
                    if name != http::header::TRANSFER_ENCODING && name != http::header::CONNECTION {
                        out = out.header(name, value);
                    }
                }
                let body = reply.bytes().await.unwrap();
                if let Some(claim) = claim {
                    let result: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    trace.lock().unwrap().push(json!({
                        "claim_reply":claim["id"], "reply":result["probe_claim"]
                    }));
                }
                out.body(axum::body::Body::from(body)).unwrap()
            }
        })
    };
    let socket = side._sockets.path().join("observed-seller.sock");
    let unix = UnixListener::bind(&socket).unwrap();
    let _proxy = tokio::spawn(async move { axum::serve(unix, proxy).await.unwrap() });

    let tls = TlsIdentity::generate().unwrap();
    let seller = Seller::new(
        Identities {
            wallet: fixture::WALLET,
            wallet_address: fixture::SELLER_WALLET,
            miner: sign,
            tls_spki_sha256: tls.spki_sha256(),
            parameters: fixture::PARAMETERS,
            verifier: fixture::VERIFIER,
            book: fixture::books(&[(MODEL, fixture::BOOK)]),
            releases: fixture::RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: fixture::RENT_PER_DAY,
            payout: 3,
            invoice_report: 0,
            work: 4,
            deploy: 5,
        },
    )
    .unwrap();
    let chain = Arc::new(LocalWalletAndStream::default());
    let mut registration = fixture::registration(chain_now(), chain_now() + 86400);
    registration["miner_pubkey"] = json!(hex::encode(sign));
    registration["tls_spki_sha256"] = json!(hex::encode(tls.spki_sha256()));
    chain.events.lock().unwrap().extend([
        ev(
            fixture::PARAMETERS,
            "tee.params.market",
            json!({"market":fixture::market()}),
        ),
        ev(
            fixture::PARAMETERS,
            "tee.params.tuning",
            json!({"tuning":fixture::tuning()}),
        ),
        ev(fixture::SELLER_WALLET, "tee.registration", registration),
        ev(
            fixture::BOOK,
            "tee.book.created",
            json!({"model_hash":hex::encode(Sha256::digest(MODEL)), "flags":0}),
        ),
    ]);
    let runtime = Runtime::new(
        seller,
        socket,
        chain,
        tls,
        Arc::new(SellerTestClock::default()),
    )
    .unwrap();
    side.secret(
        1,
        "tool_data",
        "seller/wallet",
        b"LOCAL TEST-ONLY WALLET FORMAT",
    )
    .await;
    let mut config = fixture::config();
    config["models"][MODEL][fixture::PROVIDER]["deals"] = json!(1);
    side.secret(
        2,
        "tool_data",
        "seller/config",
        &serde_json::to_vec(&config).unwrap(),
    )
    .await;
    runtime.refresh().await.unwrap();

    // Sample at the HTTPS input, before the held provider can complete.
    // The local trace independently identifies which reservation command
    // the real seller forwarded to the miner.
    let at_dispatch = Arc::new(Mutex::new(Vec::new()));
    let before_send = Arc::new(Mutex::new(Vec::new()));
    *side.probe_send_observer.lock().unwrap() = Some({
        let profile = Arc::downgrade(&profile);
        let before_send = before_send.clone();
        Arc::new(move || {
            let profile = profile.upgrade().unwrap();
            before_send
                .lock()
                .unwrap()
                .push(profile.probe.lock().unwrap().claims.get(MODEL).copied());
        })
    });
    let capture = {
        let profile = Arc::downgrade(&profile);
        let at_dispatch = at_dispatch.clone();
        router::Step::Observe(Arc::new(move || {
            let profile = profile.upgrade().unwrap();
            let probes = profile.probe.lock().unwrap();
            at_dispatch
                .lock()
                .unwrap()
                .push(probes.claims.get(MODEL).copied());
        }))
    };
    let install = |steps: Vec<router::Step>| {
        provider.probe_script(
            UPSTREAM_MODEL,
            std::iter::once(capture.clone()).chain(steps).collect(),
        );
    };
    let success = || {
        vec![
            router::Step::Head(200, "text/event-stream"),
            router::content("O"),
            router::content("K"),
            router::usage(UPSTREAM_MODEL, 9, 1, None),
            router::done(),
        ]
    };
    let failure = || {
        vec![
            router::Step::Head(500, "application/json"),
            router::Step::Bytes(br#"{"error":"scripted probe failure"}"#.to_vec()),
        ]
    };
    let terminal = async |side: &mut MinerSide, previous: Option<&str>, ok| {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                side.read_status().await;
                let entry = &side.status["profiles"][fixture::PROVIDER]["probe"][MODEL];
                // T §9.1: a pending representative already carries the
                // first admitted member's id with ok=false; wait for its end.
                if let Some(id) = entry["request_id"]
                    .as_str()
                    .filter(|id| Some(*id) != previous && !entry["at"].is_null())
                {
                    let reply = side
                        .seller_tool()
                        .get(format!("http://miner/v1/receipts/{id}"))
                        .send()
                        .await
                        .unwrap()
                        .error_for_status()
                        .unwrap();
                    let receipt = verify_envelope(
                        reply.json().await.unwrap(),
                        sign,
                        b"tee-miner/v1/receipt\0",
                    )
                    .1;
                    let cert = request_certificate(&receipt["certificate"], sign);
                    assert_eq!(receipt["request_id"], id);
                    assert!(receipt["tool"].is_null());
                    assert_eq!(cert.model_hash[..], Sha256::digest(MODEL)[..]);
                    assert_eq!(cert.context, [0; 32]);
                    assert_eq!(cert.status, 2);
                    assert_eq!(entry["ok"], ok);
                    return (id.to_owned(), cert);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("TM-17.R01 INCONCLUSIVE: no changed terminal probe receipt")
    };
    let authorizations = |start: usize, dispatch: usize| {
        let sent = trace.lock().unwrap();
        let grant = at_dispatch.lock().unwrap().get(dispatch).copied().flatten();
        let prepared = before_send.lock().unwrap().get(dispatch).copied().flatten();
        grant.is_some_and(|(id, outcome)| {
            prepared == grant
                && outcome.is_none()
                && sent[start..].iter().any(|entry| {
                    entry["claim"]["id"] == id
                        && entry["claim"]["provider"] == fixture::PROVIDER
                        && entry["claim"]["model"] == MODEL
                        && entry["claim"]["slots"] == 1
                })
        })
    };
    // T §10.9: the seller holds a claim until the group's terminal outcome;
    // its next refresh reconciles it before any reuse.
    let reconcile = async |dispatch: usize| {
        let start = trace.lock().unwrap().len();
        runtime.refresh().await.unwrap();
        let (id, _) = at_dispatch.lock().unwrap()[dispatch].unwrap();
        assert!(
            trace.lock().unwrap()[start..]
                .iter()
                .any(|entry| entry["claim_reply"] == id && entry["reply"]["done"] == true),
            "TM-17.R01 INCONCLUSIVE: no terminal reconciliation of grant {dispatch}"
        );
    };
    let probe_label = format!("probe:{UPSTREAM_MODEL}");
    install(success());
    let first = trace.lock().unwrap().len();
    side.secret(
        3,
        "provider_credential",
        fixture::PROVIDER,
        b"LOCAL_BENCH_KEY",
    )
    .await;
    runtime.refresh().await.unwrap();
    let activation = provider
        .observe(|| provider.completion(0, &probe_label))
        .await;
    assert_eq!(activation, Some(true), "TM-17.R01 INCONCLUSIVE: no completed activation after applied config and one seller refresh");
    assert!(authorizations(first, 0),
        "TM-17.R01 INCONCLUSIVE: P8 on this product dispatched activation without a live seller claim. Cannot establish an authorized failed recovery predecessor. Seller trace={:?} provider grants={:?}",
        &trace.lock().unwrap()[first..], at_dispatch.lock().unwrap());
    let (active, _) = terminal(&mut side, None, true).await;
    reconcile(0).await;

    install(failure());
    provider.script("invalidate", failure());
    let response = side
        .seller_tool()
        .post(format!(
            "http://miner/v1/infer?profile={}&model={MODEL}&context={}&stream=true",
            fixture::PROVIDER,
            "e3".repeat(32)
        ))
        .json(&json!({"messages":[],"script":"invalidate"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        500,
        "TM-17.R01 INCONCLUSIVE: no qualifying ordinary failure"
    );
    let ordinary = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    response.bytes().await.unwrap();
    // T §10.7: the receipt comes once the request finished, a little after its answer. Only then
    // its failure is known, and the one refresh below can claim the recovery.
    side.seller_tool()
        .get(format!("http://miner/v1/receipts/{ordinary}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let first = trace.lock().unwrap().len();
    runtime.refresh().await.unwrap();
    let (failed, cert) = terminal(&mut side, Some(&active), false).await;
    assert_eq!(cert.code, 500);
    assert!(
        authorizations(first, 1),
        "TM-17.R01 INCONCLUSIVE: failed predecessor has no matching live reservation"
    );
    assert_eq!(provider.outcome("invalidate"), Some(true));
    reconcile(1).await;

    // The negative trigger and the lack-of-local-headroom trigger use
    // different causes, both before the next test can dispatch.
    let count = provider.probe_count();
    let miner = side.miner.clone();
    let admissions = || {
        miner
            .records
            .lock()
            .unwrap()
            .entries
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = admissions();
    let response: Value = side
        .seller_tool()
        .get("http://miner/v1/status")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        response["profiles"][fixture::PROVIDER]["probe"][MODEL]["request_id"],
        failed
    );
    assert_eq!(
        admissions(),
        before,
        "TM-17.N01 FAIL_PRODUCT: admission without forwarded claim"
    );
    assert_eq!(provider.probe_count(), count);

    armed.store(true, Ordering::SeqCst);
    let first = trace.lock().unwrap().len();
    let _ = runtime.refresh().await;
    assert_eq!(
        admissions(),
        before,
        "TM-17.N01 FAIL_PRODUCT: admission without local headroom"
    );
    assert_eq!(provider.probe_count(), count);
    let sent = trace.lock().unwrap()[first..].to_vec();
    let deferred = sent.iter().any(|entry| {
        let id = &entry["claim"]["id"];
        entry["claim"]["provider"] == fixture::PROVIDER
            && entry["claim"]["model"] == MODEL
            && entry["claim"]["slots"] == 1
            && sent.iter().any(|reply| {
                reply["claim_reply"] == *id
                    && reply["reply"] == json!({"id":id, "done":true, "ok":false})
            })
    });
    assert!(
        deferred,
        "TM-17.N01 INCONCLUSIVE: no forwarded claim deferred without local headroom: {sent:?}"
    );
    drop(exhaust.lock().unwrap().take());

    install(
        [
            vec![
                router::Step::Signal("lawful recovery"),
                router::Step::Wait("lawful recovery"),
            ],
            failure(),
        ]
        .concat(),
    );
    let first = trace.lock().unwrap().len();
    runtime.refresh().await.unwrap();
    assert_eq!(
        provider
            .observe(|| provider.signalled("lawful recovery").then_some(()))
            .await,
        Some(()),
        "TM-17.R01 INCONCLUSIVE: lawful recovery dispatch missing"
    );
    assert!(
        authorizations(first, 2),
        "TM-17.R01 INCONCLUSIVE: unmatched recovery grant"
    );
    let prior = side
        .seller_tool()
        .get(format!("http://miner/v1/receipts/{failed}"))
        .send()
        .await
        .unwrap();
    assert_eq!(prior.status(), 200);
    let pending = admissions();
    runtime.refresh().await.unwrap();
    assert_eq!(
        admissions(),
        pending,
        "TM-17.R01 FAIL_PRODUCT: duplicate admission during pending refresh"
    );
    let recover_claim = at_dispatch.lock().unwrap()[2].unwrap().0;
    let terminal_reply = || {
        trace.lock().unwrap()[first..]
            .iter()
            .any(|entry| entry["claim_reply"] == recover_claim && entry["reply"]["done"] == true)
    };
    assert!(
        !terminal_reply(),
        "TM-17.R01 FAIL_PRODUCT: terminal claim returned before the held member was released"
    );
    provider.release("lawful recovery");
    let (replacement, cert) = terminal(&mut side, Some(&failed), false).await;
    assert_eq!((cert.code, cert.first_token_ms), (500, 0));
    assert_eq!(provider.probe_count(), count + 1);
    assert_eq!(
        profile.probe.lock().unwrap().kept[MODEL],
        std::slice::from_ref(&replacement)
    );
    assert_eq!(provider.outcome(&probe_label), Some(true));
    runtime.refresh().await.unwrap();
    assert!(
        terminal_reply(),
        "TM-17.R01 INCONCLUSIVE: no matching terminal claim reconciliation"
    );
    println!(
        "TM-17.R01 original failed group {failed}, replacement={replacement}, grants={:?}",
        at_dispatch.lock().unwrap()
    );
}

/// P18: many buyers, each with its own deal in one of two books and models,
/// stream at the same time through one seller program and one miner to the
/// HTTPS dummy; the accounting of every deal stays exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p18_concurrent_buyers_of_two_models_keep_exact_accounting() {
    const DEALS: usize = 32;
    // G8 with L = 100: reserve 200, commission 1 and payout 3.
    const COST: u64 = 204;
    let covered = |i: usize| 1 + (i % 3) as u64;
    let model = |i: usize| {
        if i.is_multiple_of(2) {
            "canonical"
        } else {
            SECOND
        }
    };
    let stream = |i: usize| fixture::stream_address(book_of(model(i)), 0x80 + i as u8);
    let deals = (0..DEALS)
        .map(|i| DealSpec {
            stream: stream(i),
            model: model(i),
            provider: profile_of(model(i)),
            length: 100,
            funds: covered(i) * COST,
        })
        .collect();
    let h = SellerHarness::start_with(deals).await;
    // The buyers come after the probe groups that the seller claimed ended.
    h.groups_ended().await;
    h.chain.calls.lock().unwrap().clear();
    let send = |i: usize, n: u64, m: &'static str| {
        let request = h
            .request_of(&h.deals[i], n)
            .json(&json!({"model":m,"messages":[],"stream":true}));
        tokio::spawn(async move {
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            (i, n, status, response.bytes().await.unwrap())
        })
    };
    // Every buyer sends one request more than its funds cover, and one
    // request in the other model, all at once.
    let mut tasks = Vec::new();
    for i in 0..DEALS {
        for n in 1..=covered(i) + 1 {
            tasks.push(send(i, n, model(i)));
        }
        tasks.push(send(i, 99, model(i + 1)));
    }
    let mut admitted: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut busy = Vec::new();
    let mut outcome = |i: usize, n: u64, status: u16, body: &[u8]| {
        if status == 200 {
            assert!(
                String::from_utf8_lossy(body).contains("data: [DONE]"),
                "deal {i} request {n} streamed to its end"
            );
            admitted.entry(i).or_default().insert(n);
        } else {
            assert_eq!(status, 402, "deal {i} request {n}");
            error_body(&serde_json::from_slice(body).unwrap(), "not_covered");
        }
    };
    for task in tasks {
        let (i, n, status, body) = task.await.unwrap();
        if n == 99 {
            assert_eq!(status, 401, "deal {i} in the other model");
            error_body(&serde_json::from_slice(&body).unwrap(), "unknown_deal");
        } else if status == 429 {
            // P8, P10: a request while another of its deal runs is additional
            // and runs only in an unpromised slot; a probe claim (T section
            // 10.9) may hold all of them for a moment. Its number is unused.
            error_body(&serde_json::from_slice(&body).unwrap(), "busy");
            busy.push((i, n));
        } else {
            outcome(i, n, status, &body);
        }
    }
    // The buyer sends a busy request again once its deal runs nothing else.
    for (i, n) in busy {
        let (status, body) = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let response = h
                    .request_of(&h.deals[i], n)
                    .json(&json!({"model":model(i),"messages":[],"stream":true}))
                    .send()
                    .await
                    .unwrap();
                let status = response.status().as_u16();
                let body = response.bytes().await.unwrap();
                if status != 429 {
                    return (status, body);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        outcome(i, n, status, &body);
    }
    let total: u64 = (0..DEALS).map(covered).sum();
    for i in 0..DEALS {
        assert_eq!(
            admitted.get(&i).map_or(0, |a| a.len() as u64),
            covered(i),
            "deal {i}: admitted exactly its funds"
        );
    }
    // P12: every admitted request is invoiced exactly once, to its own deal,
    // with the certificate of its own context and model.
    let invoices = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let invoices: Vec<WalletCall> = h
                .chain
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, c)| c.method == "invoice")
                .map(|(_, c)| c.clone())
                .collect();
            if invoices.len() as u64 >= total {
                return invoices;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        h.chain
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, c)| c.method == "invoice")
            .count() as u64,
        total,
        "no request is invoiced twice"
    );
    let mut seen = BTreeSet::new();
    for invoice in &invoices {
        let i = (0..DEALS)
            .find(|&i| stream(i) == invoice.to)
            .expect("an invoice of a known deal");
        let n = invoice.body["n"].as_u64().unwrap();
        assert!(
            admitted[&i].contains(&n),
            "deal {i} invoice {n} was admitted"
        );
        assert!(seen.insert((i, n)), "deal {i} invoice {n} once");
        let preimage = hex::decode(invoice.body["cert"]["preimage"].as_str().unwrap()).unwrap();
        assert_eq!(&preimage[36..68], &fixture::context(stream(i), n));
        assert_eq!(
            &preimage[68..100],
            &Sha256::digest(model(i).as_bytes())[..],
            "no cross-model certificate"
        );
    }
    // The invoices wait for their `tee.request.closed`: nothing is left free.
    for i in 0..DEALS {
        let (_, _, status, _) = send(i, covered(i) + 2, model(i)).await.unwrap();
        assert_eq!(status, 402, "deal {i}");
    }
    // The miner's slots are all free again.
    let status: Value = h
        .tool
        .get("http://miner/v1/status")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for profile in [fixture::PROVIDER, fixture::SECOND_PROVIDER] {
        assert_eq!(status["profiles"][profile]["slots"]["busy"], 0, "{profile}");
    }
}

/// M P8, T §10.9: the real seller program and the real miner renew an offer
/// that has no paid response after its signature. At half of its lifetime
/// the seller claims a same-level recheck, the miner runs it against the
/// HTTPS dummy, its status shows the new pass, and only then the seller
/// signs the renewal. The local wallet double reports each `withdraw` and
/// `sell` as executed and each `sell` as stored by its Book.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p8_a_renewal_recheck_runs_through_the_real_miner_before_the_renewal() {
    let h = SellerHarness::start().await;
    let probe =
        |status: &Value| status["profiles"][fixture::PROVIDER]["probe"]["canonical"].clone();
    let mut seen = 0;
    let mut sells: Vec<WalletCall> = Vec::new();
    let mut before = Value::Null;
    tokio::time::timeout(Duration::from_secs(60), async {
        while sells.len() < 2 {
            let calls: Vec<(u64, WalletCall)> = h.chain.calls.lock().unwrap()[seen..].to_vec();
            seen += calls.len();
            for (nonce, call) in calls {
                if !matches!(call.method.as_str(), "withdraw" | "sell") {
                    continue;
                }
                let mut events = vec![ev(
                    fixture::SELLER_WALLET,
                    "tee.wallet.sent",
                    json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()}),
                )];
                if call.method == "sell" {
                    let mut stored = fixture::stored_offer(&call);
                    stored["miner_pubkey"] = json!(hex::encode(h.sign));
                    events.push(ev(call.to, "tee.offer.stored", stored));
                    if sells.is_empty() {
                        // The latest lifetime counts from the signature (P8):
                        // the stored offer is due for renewal 2 s after it.
                        let mut market = fixture::market();
                        market["offer_lifetime_s"] = json!(4);
                        events.push(ev(
                            fixture::PARAMETERS,
                            "tee.params.market",
                            json!({"market":market}),
                        ));
                        before = probe(
                            &h.tool
                                .get("http://miner/v1/status")
                                .send()
                                .await
                                .unwrap()
                                .json()
                                .await
                                .unwrap(),
                        );
                    }
                    sells.push(call);
                }
                h.chain.events.lock().unwrap().extend(events);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the offer is sold and renewed");
    let signed_at = sells[0].body["signed_at"].as_u64().unwrap();
    assert!(sells[1].body["signed_at"].as_u64().unwrap() > signed_at);
    assert_eq!(sells[1].body["add_slots"], 0, "a renewal");
    let status: Value = h
        .tool
        .get("http://miner/v1/status")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let recheck = probe(&status);
    assert_eq!(recheck["ok"], true);
    assert_ne!(
        recheck["request_id"], before["request_id"],
        "a new group ran"
    );
    assert!(recheck["at"].as_u64().unwrap() / 1000 > signed_at);
    assert!(before["at"].as_u64().unwrap() / 1000 <= signed_at);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_key_stops_the_next_buyer_request() {
    use router::Step;
    let provider = Arc::new(router::Provider::default());
    let deal = DealSpec {
        stream: fixture::STREAM,
        model: "canonical",
        provider: fixture::PROVIDER,
        length: 4096,
        funds: 1_000_000,
    };
    let side = MinerSide::scripted(provider.clone()).await;
    let h = SellerHarness::start_on(side, vec![deal], None).await;
    let body = json!({"model":"canonical","messages":[],"stream":true});
    h.view_applied().await;
    let first = h.request(1).json(&body).send().await.unwrap();
    assert_eq!(first.status(), 200);
    first.bytes().await.unwrap();
    h.wait_call_where(|c| c.method == "invoice" && c.body["n"] == 1)
        .await;
    provider.probe_script(
        "deepseek/deepseek-chat-v3.1",
        vec![
            Step::Head(401, "application/json"),
            Step::Bytes(br#"{"error":{"message":"refused"}}"#.to_vec()),
        ],
    );
    let denied = h.request(2).json(&body).send().await.unwrap();
    assert_eq!(denied.status(), 401);
    denied.bytes().await.unwrap();
    h.wait_call_where(|c| c.method == "refusal" && c.body["n"] == 2)
        .await;
    let count = provider.buyer_calls();
    let next = h.request(3).json(&body).send().await.unwrap();
    assert_eq!(
        (next.status().as_u16(), provider.buyer_calls()),
        (503, count)
    );
}
