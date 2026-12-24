//! The daughter supervisor routes `/v1/sandbox/attest`, `/assign` and `/session`
//! (GOSH Sandbox §3, §4; Interfaces §4.2, §4.3), with local test evidence only: the test
//! attestor returns the REPORT_DATA it was asked to bind, which is never hardware trust.

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, Request},
    Router,
};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::FutureExt;
use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa, KeyPair};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use sandbox_client::{
    connection::{call, Tls},
    lifecycle::VerifiedDelivery as CustomerDelivery,
    session,
};
use sandbox_records::crypto::sha256;
use sandbox_records::{
    canon::Origin, sbc3, Access, AppraisalView, Artifacts, Assignment, AttestationOpening,
    AuthorizeOrder, Boot, BootKey, Checkpoint, CoveredOrder, Decision, Delivery, DeliveryEvidence,
    InferencePolicy, ModuleEvidence, NetworkRelease, OrderInit, Placement, PolicyOpening, Profile,
    Record, ReferralPolicy, Rekey, RekeyAuthorization, RekeyEvidence, RekeyOpening, RekeyStart,
    Scope, Session, Terms, TermsInference, A64,
};
use sandbox_supervisor::serve::{serve_lease, Transport};
use sandbox_supervisor::{
    chain::{Events, ProvedChain},
    gateway::{Access as GatewayAccess, ConnectionId},
    lease::{
        Byop, Chain, CommittedDelivery, Lease, Parent, PendingOrder, Workload, MAX_EVIDENCE_BODY,
    },
};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc, Arc, Mutex, OnceLock,
};
use std::time::Duration;
use tee_event_proof::{Event, Inbound};
use tee_miner::Attestor;
use tee_seller::daughter::{self, Appraiser, BootScope, Daughter};
use tee_seller::daughter_chain::{code_store, Lineage};
use tee_seller::method_id;
use tee_seller::sandbox::{Outcome, LEASE_CLOSED, LEASE_DELIVERED, ORDER_CREATED};
use tee_seller::sandbox_run::Connection;
use tokio::sync::Notify;
use tower::ServiceExt;

#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod events;

const NETWORK: [u8; 32] = [0x41; 32];
const LEASE: [u8; 64] = [0x52; 64];
const SELLER: [u8; 64] = [0x53; 64];

/// The platform's verification input, as the host supplies it.
fn collateral() -> Vec<Vec<u8>> {
    vec![vec![0xc0, 0x11], vec![0x22]]
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 8192,
    }
}

thread_local! {
    /// The customer BYOP selection of this test's Terms (GOSH Sandbox §4 "Customer BYOP");
    /// each test runs its flow on its own thread.
    static BYOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The native inference selection of this test's Terms (GOSH Sandbox §5).
    static INFERENCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The covered referral selection of this test's Terms (Extensions X7).
    static COVERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The customer's X25519 recovery secret of the tests.
const RECOVERY_SECRET: [u8; 32] = [0x5a; 32];

fn recovery_key() -> [u8; 32] {
    use hpke::{kem::X25519HkdfSha256, Deserializable, Kem, Serializable};
    let secret = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&RECOVERY_SECRET).unwrap();
    <X25519HkdfSha256 as Kem>::sk_to_pk(&secret)
        .to_bytes()
        .as_slice()
        .try_into()
        .unwrap()
}

fn policy() -> InferencePolicy {
    InferencePolicy {
        models: vec!["llama-3.1-8b-instant".into()],
        providers: vec!["https://api.groq.com/openai/v1".into()],
        max_input_price: 50,
        max_cached_price: 25,
        max_output_price: 80,
        max_total_spend: 1_000_000,
        max_tokens_per_request: 4096,
        secure_required: false,
        receipt_required: false,
    }
}

fn terms() -> Terms {
    Terms {
        customer_pubkey: key(1).verifying_key().to_bytes(),
        profile: profile(),
        minutes: 60,
        price_per_minute: 5,
        access_key: key(2).verifying_key().to_bytes(),
        byop: BYOP.with(|b| b.get()),
        seller_wallet: SELLER,
        inference: INFERENCE.with(|i| i.get()).then(|| TermsInference {
            recovery_key: recovery_key(),
            inference_policy: policy(),
        }),
        referral_policy: ReferralPolicy {
            covered: COVERED.with(|c| c.get()),
        },
    }
}

/// The test chain's canonical inference wallet of every key.
const BUYER_WALLET: [u8; 64] = [0xbb; 64];

fn boot() -> Boot {
    Boot {
        network: NETWORK,
        placement: Placement::Vlek {
            hosting_profile_sha256: [0x9d; 32],
            csp_id: vec![1, 2],
            allocation_id: b"alloc-1".to_vec(),
        },
        daughter_release: [0x66; 32],
        profile: profile(),
        tls_spki_sha256: sha256(&tls_key().1),
        endpoint: Origin::parse("https://203.0.113.7:8700").unwrap(),
        key: BootKey::AssignmentPubkey(key(4).verifying_key().to_bytes()),
    }
}

/// The daughter's TLS key (PKCS#8, SPKI), whose SPKI digest Boot binds.
fn tls_key() -> &'static (Vec<u8>, Vec<u8>) {
    static KEY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = KeyPair::generate().unwrap();
        (key.serialize_der(), key.public_key_der())
    })
}

fn artifacts() -> Artifacts {
    Artifacts {
        rootfs_sha256: [1; 32],
        runsc_sha256: [2; 32],
        enforcement_sha256: [3; 32],
    }
}

/// Test evidence: the REPORT_DATA itself.
struct EchoAttestor;

#[async_trait]
impl Attestor for EchoAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        Ok(report_data.to_vec())
    }
}

#[derive(Default)]
struct Facts {
    order_address: Option<A64>,
    seller_wallet: Option<A64>,
    pending: Option<PendingOrder>,
    committed: Option<CommittedDelivery>,
    /// The proved Init of the inference wallet, and the key it was asked for.
    buyer_init: Option<Checkpoint>,
    buyer_asked: Option<[u8; 32]>,
    /// The keys of the daughter's sent wallet Inits and the outcomes of the next ones
    /// (`Accepted` when none is queued).
    wallet_inits: Vec<[u8; 32]>,
    wallet_init_outcomes: Vec<Outcome>,
    /// The order's committed native rekey binding.
    rekey: Option<(u64, [u8; 32])>,
    /// The proved module delivery of the order (GOSH Sandbox §3).
    module: Option<Lineage>,
    /// The proved module recheck: its checkpoint and the Boot it rechecked (Extensions X12).
    recheck: Option<(Checkpoint, [u8; 32])>,
    /// The wallet keys and policy hashes of the started test buyers (GOSH Sandbox §5).
    buyers_started: Vec<([u8; 32], [u8; 32])>,
    /// The committed-lease gate of the latest started test buyer.
    buyer_gate: Option<std::sync::Arc<sandbox_supervisor::test_buyer::Gate>>,
    /// When set, the started test buyer is the real one over [`Recorder`], and its start ends
    /// only once this is notified.
    real_start: Option<std::sync::Arc<tokio::sync::Notify>>,
    real: Option<(
        std::sync::Arc<Recorder>,
        std::sync::Arc<sandbox_supervisor::test_buyer::PolicyWallet>,
        tempfile::TempDir,
    )>,
}

/// W1: a native inference wallet that records its sends and whether its key is wiped.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<String>>,
    closed: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl tee_buyer::Wallet for Recorder {
    async fn deploy(&self) {}
    async fn send(
        &self,
        _to: [u8; 64],
        method: &str,
        _fields: Vec<u8>,
        _value: u128,
    ) -> tee_buyer::Sent {
        let mut sent = self.sent.lock().unwrap();
        sent.push(method.into());
        tee_buyer::Sent::Unknown(Some(sent.len() as u64))
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<tee_seller::Event>, u64) {
        (Vec::new(), 1)
    }
}

impl sandbox_supervisor::test_buyer::Native for Recorder {
    fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

struct Unlimited;

#[async_trait]
impl sandbox_supervisor::test_buyer::Funds for Unlimited {
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn balance(&self) -> Option<u128> {
        Some(u128::MAX)
    }
}

#[derive(Default)]
struct TestChain(Mutex<Facts>);

#[async_trait]
impl Chain for TestChain {
    async fn pending_order(&self, lease: &[u8; 64]) -> Option<PendingOrder> {
        let facts = self.0.lock().unwrap();
        (lease == facts.order_address.as_ref().unwrap_or(&LEASE))
            .then(|| facts.pending.clone())
            .flatten()
    }
    async fn parent(&self, seller_wallet: &[u8; 64]) -> Option<Parent> {
        let facts = self.0.lock().unwrap();
        (seller_wallet == facts.seller_wallet.as_ref().unwrap_or(&SELLER)).then(|| Parent {
            key: key(5).verifying_key().to_bytes(),
            identity_sha256: sbc3::Registration(registration()).identity_sha256(),
        })
    }
    async fn delivery(&self, lease: &[u8; 64]) -> Option<CommittedDelivery> {
        let facts = self.0.lock().unwrap();
        (lease == facts.order_address.as_ref().unwrap_or(&LEASE))
            .then(|| facts.committed.clone())
            .flatten()
    }
    async fn module_lineage(
        &self,
        placement: &Placement,
        lease: &[u8; 64],
        seller_wallet: &[u8; 64],
    ) -> Option<Lineage> {
        (*placement == module_boot().placement && lease == &LEASE && seller_wallet == &SELLER)
            .then(|| self.0.lock().unwrap().module.clone())
            .flatten()
    }
    async fn module_recheck(
        &self,
        placement: &Placement,
        lineage: &Lineage,
        at: &Checkpoint,
        boot_sha256: &[u8; 32],
    ) -> Option<[u8; 32]> {
        let facts = self.0.lock().unwrap();
        (*placement == module_boot().placement
            && facts.module.as_ref() == Some(lineage)
            && facts.recheck == Some((*at, *boot_sha256)))
        .then_some(lineage.current_hw_identity)
    }
    async fn buyer_wallet_init(&self, key: &[u8; 32]) -> Option<Checkpoint> {
        let mut facts = self.0.lock().unwrap();
        facts.buyer_asked = Some(*key);
        facts.buyer_init
    }
    async fn rekey_binding(&self, lease: &[u8; 64]) -> Option<(u64, [u8; 32])> {
        (lease == &LEASE)
            .then(|| self.0.lock().unwrap().rekey)
            .flatten()
    }
    fn buyer_wallet(&self, _buyer_wallet_pubkey: &[u8; 32]) -> Option<[u8; 64]> {
        Some(BUYER_WALLET)
    }
    async fn start_test_buyer(
        &self,
        seed: &[u8; 32],
        policy: InferencePolicy,
        gate: std::sync::Arc<sandbox_supervisor::test_buyer::Gate>,
    ) -> Option<sandbox_supervisor::test_buyer::TestBuyer> {
        use sandbox_supervisor::test_buyer::{Native, PolicyWallet, TestBuyer};
        let key = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let release = {
            let mut facts = self.0.lock().unwrap();
            facts.buyers_started.push((key, policy.sha256()));
            facts.buyer_gate = Some(gate.clone());
            facts.real_start.clone()?
        };
        let native = std::sync::Arc::new(Recorder::default());
        let as_native: std::sync::Arc<dyn Native> = native.clone();
        let wallet = std::sync::Arc::new(PolicyWallet::new(
            as_native.clone(),
            &policy,
            std::sync::Arc::new(Unlimited),
            gate.clone(),
        ));
        tee_buyer::Wallet::events(&*wallet).await;
        let disk = tempfile::tempdir().unwrap();
        let fees = tee_seller::Fees {
            rent_per_day: 86_400,
            payout: 3,
            invoice_report: 0,
            work: 4,
            deploy: 11,
        };
        let buyer = tee_buyer::Buyer::start(
            wallet.clone(),
            [7; 64],
            [6; 64],
            tee_seller::k1::PackageIds::Legacy([7; 320]),
            [8; 32],
            fees,
            disk.path().into(),
        )
        .await;
        let started = TestBuyer::new(buyer, policy, gate, as_native);
        self.0.lock().unwrap().real = Some((native, wallet, disk));
        release.notified().await;
        Some(started)
    }
    async fn init_buyer_wallet(&self, key: &SigningKey) -> Outcome {
        let mut facts = self.0.lock().unwrap();
        facts.wallet_inits.push(key.verifying_key().to_bytes());
        if facts.wallet_init_outcomes.is_empty() {
            Outcome::Accepted
        } else {
            facts.wallet_init_outcomes.remove(0)
        }
    }
}

#[derive(Default)]
struct TestWorkload {
    started: AtomicUsize,
    stopped: AtomicUsize,
    running: AtomicBool,
    /// The number of next stops that do not show the termination.
    failing_stops: AtomicUsize,
    first_stop_failed: Notify,
    retry_gate: Mutex<Option<mpsc::Receiver<()>>>,
    retry_entered: Notify,
    /// The number of next starts that fail.
    failing_starts: AtomicUsize,
    stop_thread: Mutex<Option<std::thread::ThreadId>>,
    byop: Mutex<Option<Option<Byop>>>,
}

impl Workload for TestWorkload {
    fn start(&self, requested: &Profile, byop: Option<&Byop>) -> Result<(), String> {
        assert_eq!(requested, &profile());
        let failing = self
            .failing_starts
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        if failing.is_ok() {
            return Err("cannot start runsc".to_owned());
        }
        *self.byop.lock().unwrap() = Some(byop.cloned());
        self.started.fetch_add(1, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn stop(&self) -> Result<(), String> {
        *self.stop_thread.lock().unwrap() = Some(std::thread::current().id());
        let attempt = self.stopped.fetch_add(1, Ordering::SeqCst);
        if attempt == 1 {
            if let Some(release) = self.retry_gate.lock().unwrap().take() {
                self.retry_entered.notify_one();
                release.recv().map_err(|error| error.to_string())?;
            }
        }
        match self
            .failing_stops
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        {
            Ok(_) => {
                if attempt == 0 {
                    self.first_stop_failed.notify_one();
                }
                Err("termination not shown".to_owned())
            }
            Err(_) => {
                self.running.store(false, Ordering::SeqCst);
                Ok(())
            }
        }
    }
}

struct Setup {
    lease: Arc<Lease>,
    router: Router,
    chain: Arc<TestChain>,
    workload: Arc<TestWorkload>,
}

fn setup() -> Setup {
    let chain = Arc::new(TestChain::default());
    chain.0.lock().unwrap().pending = Some(PendingOrder {
        terms: terms(),
        chain_time_s: 1_000,
    });
    let workload = Arc::new(TestWorkload::default());
    let lease = Lease::new(
        boot(),
        profile(),
        artifacts(),
        collateral(),
        Arc::new(EchoAttestor),
        chain.clone(),
        workload.clone(),
    )
    .unwrap();
    Setup {
        router: lease.clone().router(),
        lease,
        chain,
        workload,
    }
}

/// The peer address the listener gives each test connection: one host per connection.
fn peer(connection: u64) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, connection as u8], 40_000))
}

async fn post(router: &Router, connection: u64, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    request.extensions_mut().insert(ConnectionId(connection));
    request
        .extensions_mut()
        .insert(ConnectInfo(peer(connection)));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    (
        status,
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
}

fn code(body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap();
    v["error"]["code"].as_str().unwrap().to_owned()
}

fn boot_request(challenge: [u8; 32]) -> Vec<u8> {
    format!(
        "{{\"challenge\":\"{}\",\"stage\":\"boot\"}}",
        hex(&challenge)
    )
    .into_bytes()
}

/// The stage-1 request of `purpose` (Interfaces §4.2).
fn session_request(challenge: [u8; 32], lease: &[u8; 64], purpose: &str) -> Vec<u8> {
    session_for(challenge, lease, &SELLER, &terms().sha256(), purpose)
}

fn session_for(
    challenge: [u8; 32],
    lease: &A64,
    seller_wallet: &A64,
    terms_sha256: &[u8; 32],
    purpose: &str,
) -> Vec<u8> {
    format!(
        "{{\"challenge\":\"{}\",\"lease\":\"{}\",\"purpose\":\"{}\",\"seller_wallet\":\"{}\",\"stage\":\"session\",\"terms_sha256\":\"{}\"}}",
        hex(&challenge),
        hex(lease),
        purpose,
        hex(seller_wallet),
        hex(terms_sha256)
    )
    .into_bytes()
}

fn assign_scope() -> Vec<u8> {
    assignment_scope(&assignment([0; 32]))
}

fn assignment_scope(a: &Assignment) -> Vec<u8> {
    format!(
        "{{\"lease\":\"{}\",\"seller_wallet\":\"{}\",\"terms_sha256\":\"{}\"}}",
        hex(&a.lease),
        hex(&a.seller_wallet),
        hex(&a.terms_sha256)
    )
    .into_bytes()
}

/// The opening a verifier records from one attest exchange.
fn opening<T: Record>(challenge: [u8; 32], body: &[u8]) -> AttestationOpening<T> {
    let v: Value = serde_json::from_slice(body).unwrap();
    let hexes = collateral().iter().map(|c| Value::from(hex(c))).collect();
    assert_eq!(v["collateral"], Value::Array(hexes));
    let record = T::from_canonical(
        &serde_json::to_vec(&v["record"]).unwrap(), // serde_json sorts members
    )
    .unwrap();
    AttestationOpening {
        record,
        challenge,
        evidence: unhex(v["evidence"].as_str().unwrap()),
        collateral: collateral(),
    }
}

#[test]
fn a_daughter_without_collateral_is_not_started() {
    let chain = Arc::new(TestChain::default());
    let workload = Arc::new(TestWorkload::default());
    {
        let empty = Vec::new();
        assert!(Lease::new(
            boot(),
            profile(),
            artifacts(),
            empty,
            Arc::new(EchoAttestor),
            chain.clone(),
            workload.clone(),
        )
        .is_err());
    }
}

#[tokio::test]
async fn boot_attestation_binds_the_daughter_report_data() {
    let s = setup();
    let challenge = [0x21; 32];
    let (status, body) = post(&s.router, 1, "/v1/sandbox/attest", boot_request(challenge)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    // Extensions X12.2: exactly the canonical AttestationOpening, with the challenge.
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(serde_json::to_vec(&v).unwrap(), body);
    assert_eq!(v.as_object().unwrap().len(), 4);
    assert_eq!(v["challenge"], Value::from(hex(&challenge)));
    let opening: AttestationOpening<Boot> = opening(challenge, &body);
    assert_eq!(opening.record, boot());
    assert_eq!(
        opening.evidence,
        sbc3::report_data(sbc3::STAGE_BOOT, &challenge, &boot().sha256())
    );
}

/// A request body of `total` bytes in 64 KiB chunks that counts the bytes the server
/// pulled from it.
fn counted_body(total: usize) -> (Body, Arc<AtomicUsize>) {
    const CHUNK: usize = 64 * 1024;
    let pulled = Arc::new(AtomicUsize::new(0));
    let counter = pulled.clone();
    let chunks = (0..total.div_ceil(CHUNK)).map(move |i| {
        let len = CHUNK.min(total - i * CHUNK);
        counter.fetch_add(len, Ordering::SeqCst);
        Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b' '; len]))
    });
    (
        Body::from_stream(futures_util::stream::iter(chunks)),
        pulled,
    )
}

/// Security Protocol S4 and Extensions X12.1: every evidence-bearing lease route reads a
/// body up to the 2 MiB bound and stops reading one above it, before allocating it.
#[tokio::test]
async fn request_bodies_are_bounded_while_reading() {
    let s = setup();
    let bound = MAX_EVIDENCE_BODY;
    for path in [
        "/v1/sandbox/attest",
        "/v1/sandbox/assign",
        "/v1/sandbox/session",
    ] {
        for (total, read_all) in [(bound, true), (2 * bound, false)] {
            let (body, pulled) = counted_body(total);
            let mut request = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(body)
                .unwrap();
            request.extensions_mut().insert(ConnectionId(1));
            request.extensions_mut().insert(ConnectInfo(peer(1)));
            let response = s.router.clone().oneshot(request).await.unwrap();
            let status = response.status().as_u16();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!((status, code(&body).as_str()), (400, "malformed"), "{path}");
            let pulled = pulled.load(Ordering::SeqCst);
            if read_all {
                assert_eq!(pulled, bound, "{path}");
            } else {
                assert!(pulled <= bound + 64 * 1024, "{path} pulled {pulled}");
            }
        }
    }
}

#[tokio::test]
async fn malformed_attest_and_session_before_assignment_are_refused() {
    let s = setup();
    for body in [
        b"{\"challenge\":\"00\",\"stage\":\"boot\"}".to_vec(),
        b"{\"stage\":\"boot\"}".to_vec(),
        format!(
            "{{\"challenge\":\"{}\",\"stage\":\"other\"}}",
            hex(&[1; 32])
        )
        .into_bytes(),
        format!("{{\"stage\":\"boot\",\"challenge\":\"{}\"}}", hex(&[1; 32])).into_bytes(),
        format!(
            "{{\"challenge\":\"{}\",\"stage\":\"boot\",\"x\":\"1\"}}",
            hex(&[1; 32])
        )
        .into_bytes(),
    ] {
        let (status, body) = post(&s.router, 1, "/v1/sandbox/attest", body).await;
        assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    }
    // Interfaces §4.2: a stage-1 request names exactly one known purpose.
    let unknown = session_request([1; 32], &LEASE, "other");
    let missing = String::from_utf8(session_request([1; 32], &LEASE, "x"))
        .unwrap()
        .replace("\"purpose\":\"x\",", "")
        .into_bytes();
    for body in [unknown, missing] {
        let (status, body) = post(&s.router, 1, "/v1/sandbox/attest", body).await;
        assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    }
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([1; 32], &LEASE, "delivery"),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
}

struct Assigned {
    boot: AttestationOpening<Boot>,
    assignment: Assignment,
    parent_signature: [u8; 64],
    assignment_signature: [u8; 64],
}

fn assignment(challenge: [u8; 32]) -> Assignment {
    Assignment {
        network: NETWORK,
        allocation: boot().placement.sha256(),
        boot_sha256: boot().sha256(),
        lease: LEASE,
        terms_sha256: terms().sha256(),
        challenge,
        seller_wallet: SELLER,
        parent_addresses: if BYOP.with(|b| b.get()) {
            parent_addresses()
        } else {
            Vec::new()
        },
    }
}

/// The parent's public control-plane addresses of a BYOP Assignment; none is the peer of any
/// test connection.
fn parent_addresses() -> Vec<String> {
    vec!["198.51.100.7".into(), "2001:db8::7".into()]
}

fn submit(a: &Assignment, parent: &SigningKey, co: &SigningKey) -> Vec<u8> {
    let mut out = b"{\"assignment\":".to_vec();
    out.extend_from_slice(&a.to_canonical());
    out.extend_from_slice(
        format!(
            ",\"assignment_signature\":\"{}\",\"parent_signature\":\"{}\"}}",
            hex(&co.sign(&a.sha256()).to_bytes()),
            hex(&parent.sign(&a.sha256()).to_bytes())
        )
        .as_bytes(),
    );
    out
}

/// The parent's exchange on connection 1: Boot, assign challenge, submit.
async fn assign(s: &Setup) -> Assigned {
    assign_order(s, assignment([0; 32])).await
}

async fn assign_order(s: &Setup, mut a: Assignment) -> Assigned {
    let boot_challenge = [0x22; 32];
    let (_, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        boot_request(boot_challenge),
    )
    .await;
    let boot = opening(boot_challenge, &body);
    let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", assignment_scope(&a)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_slice(&body).unwrap();
    a.challenge = unhex(v["challenge"].as_str().unwrap()).try_into().unwrap();
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&a, &key(5), &key(4)),
    )
    .await;
    assert_eq!((status, &body[..]), (200, &b"{}"[..]));
    Assigned {
        boot,
        parent_signature: key(5).sign(&a.sha256()).to_bytes(),
        assignment_signature: key(4).sign(&a.sha256()).to_bytes(),
        assignment: a,
    }
}

#[tokio::test]
async fn assignment_challenge_needs_a_funded_pending_order_and_is_scoped() {
    let s = setup();
    s.chain.0.lock().unwrap().pending = None;
    let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    let mut other = terms();
    other.minutes = 61;
    s.chain.0.lock().unwrap().pending = Some(PendingOrder {
        terms: other,
        chain_time_s: 1_000,
    });
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    assert_eq!(status, 503, "terms differ from the committed order");
    s.chain.0.lock().unwrap().pending = Some(PendingOrder {
        terms: terms(),
        chain_time_s: 1_000,
    });
    let (_, first) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    let (_, again) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    assert_eq!(first, again, "same connection and scope: same challenge");
    let (_, foreign) = post(&s.router, 2, "/v1/sandbox/assign", assign_scope()).await;
    assert_ne!(first, foreign);
    // The challenge of connection 1 cannot be consumed on connection 2.
    let v: Value = serde_json::from_slice(&first).unwrap();
    let a = assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap());
    let (status, body) = post(
        &s.router,
        2,
        "/v1/sandbox/assign",
        submit(&a, &key(5), &key(4)),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
}

/// Interfaces §3 "Session Artifacts equals the selected ProfileEntry": a daughter serves
/// only Terms of exactly its Boot profile, never a smaller one it merely covers.
#[tokio::test]
async fn assignment_challenge_needs_the_boot_profile_of_the_terms() {
    let s = setup();
    let mut smaller = terms();
    smaller.profile.vcpu = 1;
    s.chain.0.lock().unwrap().pending = Some(PendingOrder {
        terms: smaller.clone(),
        chain_time_s: 1_000,
    });
    let scope = format!(
        "{{\"lease\":\"{}\",\"seller_wallet\":\"{}\",\"terms_sha256\":\"{}\"}}",
        hex(&LEASE),
        hex(&SELLER),
        hex(&smaller.sha256())
    );
    let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", scope.into_bytes()).await;
    assert_eq!(status, 503);
    assert_eq!(code(&body), "not_ready");
}

#[tokio::test]
async fn assignment_submit_checks_boot_scope_and_both_signatures_once() {
    let s = setup();
    // Without an appraised Boot on this connection there is no original to keep.
    let (_, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let early = assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap());
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&early, &key(5), &key(4)),
    )
    .await;
    assert_eq!(status, 503);
    post(&s.router, 1, "/v1/sandbox/attest", boot_request([0x26; 32])).await;
    let (_, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let challenge: [u8; 32] = unhex(v["challenge"].as_str().unwrap()).try_into().unwrap();
    let good = assignment(challenge);
    for (a, parent, co, expected) in [
        (
            Assignment {
                boot_sha256: [0; 32],
                ..good.clone()
            },
            key(5),
            key(4),
            (400, "malformed"),
        ),
        (
            Assignment {
                allocation: [0; 32],
                ..good.clone()
            },
            key(5),
            key(4),
            (400, "malformed"),
        ),
        (
            Assignment {
                network: [0; 32],
                ..good.clone()
            },
            key(5),
            key(4),
            (400, "malformed"),
        ),
        (
            Assignment {
                challenge: [0; 32],
                ..good.clone()
            },
            key(5),
            key(4),
            (400, "malformed"),
        ),
        (
            Assignment {
                terms_sha256: [0; 32],
                ..good.clone()
            },
            key(5),
            key(4),
            (400, "malformed"),
        ),
        // Interfaces §2: no parent addresses for other Terms than BYOP.
        (
            Assignment {
                parent_addresses: vec!["198.51.100.7".into()],
                ..good.clone()
            },
            key(5),
            key(4),
            (400, "malformed"),
        ),
        (good.clone(), key(6), key(4), (401, "bad_signature")),
        (good.clone(), key(5), key(6), (401, "bad_signature")),
    ] {
        let (status, body) =
            post(&s.router, 1, "/v1/sandbox/assign", submit(&a, &parent, &co)).await;
        assert_eq!((status, code(&body).as_str()), expected);
    }
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&good, &key(5), &key(4)),
    )
    .await;
    assert_eq!(status, 200);
    // One use: replay and any new assignment of this Boot are refused.
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&good, &key(5), &key(4)),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (404, "not_found"));
    let (status, _) = post(&s.router, 3, "/v1/sandbox/assign", assign_scope()).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn session_attestation_needs_the_assigned_scope() {
    let s = setup();
    assign(&s).await;
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x23; 32], &[0x54; 64], "delivery"),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    let challenge = [0x23; 32];
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request(challenge, &LEASE, "delivery"),
    )
    .await;
    assert_eq!(status, 200);
    let opening: AttestationOpening<Session> = opening(challenge, &body);
    let record = &opening.record;
    assert_eq!(record.network, NETWORK);
    assert_eq!(record.lease, LEASE);
    assert_eq!(record.terms_sha256, terms().sha256());
    assert_eq!(record.seller_wallet, SELLER);
    assert_eq!(
        record.parent_identity_sha256,
        sbc3::Registration(registration()).identity_sha256()
    );
    assert_eq!(record.daughter_release, boot().daughter_release);
    assert_eq!(record.boot_sha256, boot().sha256());
    assert_eq!(record.profile, profile());
    assert_eq!(record.observed_resources, profile());
    assert_eq!(record.artifacts, artifacts());
    assert_eq!(record.tls_spki_sha256, boot().tls_spki_sha256);
    assert_eq!(record.endpoint, boot().endpoint);
    assert!(record.inference.is_none());
    assert_eq!(
        opening.evidence,
        sbc3::report_data(sbc3::STAGE_SESSION, &challenge, &record.sha256())
    );
    // Boot and Session stages bind different REPORT_DATA for the same challenge.
    assert_ne!(
        opening.evidence,
        sbc3::report_data(sbc3::STAGE_BOOT, &challenge, &record.sha256())
    );
    // The Session is the same on every later exchange.
    let (_, again) = post(
        &s.router,
        2,
        "/v1/sandbox/attest",
        session_request([0x24; 32], &LEASE, "live"),
    )
    .await;
    let again: AttestationOpening<Session> = opening_of(&again);
    assert_eq!(&again.record, record);
}

fn opening_of(body: &[u8]) -> AttestationOpening<Session> {
    opening([0; 32], body)
}

struct Delivered {
    delivery: Delivery,
    carrier: Vec<u8>,
    /// Extensions X12.2: the parent's pending delivery evidence handoff.
    handoff: Vec<u8>,
}

/// The parent's Session exchange, the Delivery it signs, its acknowledged evidence handoff on
/// the assigning connection and the committed delivery.
async fn deliver(s: &Setup, assigned: &Assigned, ends_at: u64) -> Delivered {
    let challenge = [0x25; 32];
    let (_, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_for(
            challenge,
            &assigned.assignment.lease,
            &assigned.assignment.seller_wallet,
            &assigned.assignment.terms_sha256,
            "delivery",
        ),
    )
    .await;
    let d = commit(s, assigned, opening(challenge, &body), ends_at);
    let (status, ack) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&ack));
    d
}

/// The W4 registration of the test parent key(5).
fn registration() -> [u8; sbc3::REGISTRATION_LEN] {
    let mut registration = [0u8; sbc3::REGISTRATION_LEN];
    registration[..32].copy_from_slice(&key(5).verifying_key().to_bytes());
    registration
}

/// The block of the test order decision.
const DECISION_BLOCK: [u8; 32] = [0x2a; 32];

/// Extensions X12: a parent's appraisal view at `decision_block`.
fn view(decision_block: [u8; 32]) -> AppraisalView {
    let at = Checkpoint {
        block_id: [0x91; 32],
        transaction_id: [0x92; 32],
        event_index: 1,
    };
    AppraisalView {
        decision_block,
        policies: vec![PolicyOpening {
            verifier: [0x93; 64],
            selection: at,
            selected_code_id: [0x94; 32],
            code_hash: [0x95; 32],
            policy_sha256: [0x96; 32],
        }],
        admissions: vec![at],
    }
}

/// Extensions X12.2: `{certificate,decision,delivery,evidence}`.
fn handoff_body(
    certificate: &[u8],
    decision: &Decision,
    delivery: &Delivery,
    evidence: &DeliveryEvidence,
) -> Vec<u8> {
    let mut o = format!("{{\"certificate\":\"{}\",\"decision\":", hex(certificate)).into_bytes();
    o.extend_from_slice(&decision.to_canonical());
    o.extend_from_slice(b",\"delivery\":");
    o.extend_from_slice(&delivery.to_canonical());
    o.extend_from_slice(b",\"evidence\":");
    o.extend_from_slice(&evidence.to_canonical());
    o.push(b'}');
    o
}

/// The Delivery of the parent's `session`, its evidence handoff and the committed delivery.
fn commit(
    s: &Setup,
    assigned: &Assigned,
    session: AttestationOpening<Session>,
    ends_at: u64,
) -> Delivered {
    let challenge = session.challenge;
    let module = s
        .chain
        .0
        .lock()
        .unwrap()
        .module
        .as_ref()
        .map(|l| ModuleEvidence {
            certification: l.certification,
            recording: l.recording,
            machine: l.machine,
        });
    let evidence = DeliveryEvidence {
        boot: assigned.boot.clone(),
        boot_view: view([0x2b; 32]),
        assignment: assigned.assignment.clone(),
        parent_signature: assigned.parent_signature,
        assignment_signature: assigned.assignment_signature,
        session: session.clone(),
        session_view: view(DECISION_BLOCK),
        buyer_wallet_init: s.chain.0.lock().unwrap().buyer_init,
        module,
    };
    let delivery = Delivery {
        manifest: session.record,
        attestation_challenge: challenge,
        evidence_sha256: evidence.sha256(),
    };
    let preimage = sbc3::Preimage {
        kind: sbc3::LEASE_DELIVERED,
        scope: sbc3::scope(
            &delivery.manifest.network,
            &delivery.manifest.lease,
            &delivery.manifest.seller_wallet,
        ),
        issued_at: 1_000,
        digest: delivery.sha256(),
        aux: key(9).verifying_key().to_bytes(),
    };
    let certificate = sbc3::Certificate {
        preimage,
        signature: key(5)
            .sign(&sandbox_records::crypto::sha256(&preimage.to_bytes()))
            .to_bytes(),
    };
    let mut carrier = registration().to_vec();
    carrier.extend_from_slice(&[0; 8]);
    carrier.extend_from_slice(&certificate.to_bytes());
    s.chain.0.lock().unwrap().committed = Some(CommittedDelivery {
        delivery: delivery.clone(),
        carrier: carrier.clone().try_into().unwrap(),
        ends_at,
        chain_time_s: 1_000,
    });
    let decision = Decision {
        block_id: DECISION_BLOCK,
        order_init_hash: [0x97; 32],
        terms_sha256: delivery.manifest.terms_sha256,
        checkpoint_time: 1_000,
        authority_until: 2_000,
        registration: registration(),
    };
    let handoff = handoff_body(&certificate.to_bytes(), &decision, &delivery, &evidence);
    Delivered {
        delivery,
        carrier,
        handoff,
    }
}

/// Extensions X12.1: one evidence read on `connection`.
async fn read(
    s: &Setup,
    d: &Delivered,
    connection: u64,
    opening: &str,
    generation: u64,
) -> (u16, Vec<u8>) {
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let body = session::read_request(&scope, opening, generation);
    post(&s.router, connection, "/v1/sandbox/session", body).await
}

fn scope_body(delivery: &Delivery) -> Vec<u8> {
    Scope {
        lease: delivery.manifest.lease,
        delivery_sha256: delivery.sha256(),
    }
    .to_canonical()
}

/// The client's fresh live Session check on `connection`.
async fn live(s: &Setup, connection: u64, challenge: [u8; 32]) {
    let (status, _) = post(
        &s.router,
        connection,
        "/v1/sandbox/attest",
        session_request(challenge, &LEASE, "live"),
    )
    .await;
    assert_eq!(status, 200);
}

fn access_submit(scope: &Scope, access: &Access, signer: &SigningKey) -> Vec<u8> {
    let mut out = b"{\"access\":".to_vec();
    out.extend_from_slice(&access.to_canonical());
    out.extend_from_slice(b",\"scope\":");
    out.extend_from_slice(&scope.to_canonical());
    out.extend_from_slice(
        format!(
            ",\"signature\":\"{}\"}}",
            hex(&signer.sign(&access.sha256()).to_bytes())
        )
        .as_bytes(),
    );
    out
}

#[tokio::test]
async fn winning_delivery_opens_the_session_and_a_connection_bound_token() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    assert_eq!(
        s.workload.started.load(Ordering::SeqCst),
        0,
        "no work before the committed is proved"
    );
    live(&s, 5, [0x31; 32]).await;
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(serde_json::to_vec(&v).unwrap(), body, "canonical response");
    let members: Vec<&String> = v.as_object().unwrap().keys().collect();
    // Extensions X12.1: the digests of the immutable evidence objects.
    assert_eq!(
        members,
        [
            "access",
            "certificate",
            "current_binding_sha256",
            "current_generation",
            "delivery",
            "evidence_sha256",
            "live_sha256"
        ]
    );
    assert_eq!(v["certificate"].as_str().unwrap(), hex(&d.carrier));
    assert_eq!(v["current_generation"], "0");
    assert_eq!(v["current_binding_sha256"], hex(&d.delivery.sha256()));
    assert_eq!(v["evidence_sha256"], hex(&d.delivery.evidence_sha256));
    let delivery = Delivery::from_canonical(&serde_json::to_vec(&v["delivery"]).unwrap()).unwrap();
    assert_eq!(delivery, d.delivery);
    // The reads on this connection: the exact original evidence and live opening.
    let (status, body) = read(&s, &d, 5, "delivery", 0).await;
    assert_eq!(status, 200);
    let evidence = DeliveryEvidence::from_canonical(&body).unwrap();
    assert_eq!(evidence.sha256(), d.delivery.evidence_sha256);
    let (status, body) = read(&s, &d, 5, "live", 0).await;
    assert_eq!(status, 200);
    let live = AttestationOpening::<Session>::from_canonical(&body).unwrap();
    assert_eq!(hex(&live.sha256()), v["live_sha256"].as_str().unwrap());
    assert_eq!(live.challenge, [0x31; 32]);
    assert_eq!(live.record, d.delivery.manifest);
    for (connection, opening, generation) in [(6, "delivery", 0), (5, "rekey", 1), (5, "live", 1)] {
        let (status, _) = read(&s, &d, connection, opening, generation).await;
        assert_ne!(status, 200, "{connection} {opening} {generation}");
    }
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    assert_eq!(access.network, NETWORK);
    assert_eq!(access.lease, LEASE);
    assert_eq!(access.request_sha256, scope.sha256());
    assert_eq!(access.tls_spki_sha256, boot().tls_spki_sha256);
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 1);
    assert_eq!(*s.workload.byop.lock().unwrap(), Some(None));
    // A wrong key is refused; the challenge stays usable for the right one.
    let (status, body) = post(
        &s.router,
        5,
        "/v1/sandbox/session",
        access_submit(&scope, &access, &key(3)),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (401, "bad_signature"));
    // On another connection the challenge is not outstanding.
    let (status, _) = post(
        &s.router,
        6,
        "/v1/sandbox/session",
        access_submit(&scope, &access, &key(2)),
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = post(
        &s.router,
        5,
        "/v1/sandbox/session",
        access_submit(&scope, &access, &key(2)),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 1);
    let token: [u8; 32] = unhex(v["access_token"].as_str().unwrap())
        .try_into()
        .unwrap();
    assert!(s.lease.admit(ConnectionId(5), &token).is_some());
    assert!(s.lease.admit(ConnectionId(6), &token).is_none());
    // Replay of the consumed challenge is refused.
    let (status, _) = post(
        &s.router,
        5,
        "/v1/sandbox/session",
        access_submit(&scope, &access, &key(2)),
    )
    .await;
    assert_eq!(status, 400);
    // The connection ends: its token is gone.
    s.lease.connection_closed(ConnectionId(5));
    assert!(s.lease.admit(ConnectionId(5), &token).is_none());
    // A fresh connection needs its own fresh live check.
    let (status, _) = post(&s.router, 7, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
}

/// A local launch failure stops nothing paid: the request answers `503 not_ready`, the lease
/// stays, and the next request starts the workload again; while it keeps failing, every request
/// answers `503 not_ready`.
#[tokio::test]
async fn a_failed_workload_start_is_tried_again_by_the_next_request() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    live(&s, 5, [0x31; 32]).await;
    s.workload.failing_starts.store(2, Ordering::SeqCst);
    for _ in 0..2 {
        let (status, body) =
            post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
        assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    }
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 1);
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn no_session_without_delivery_or_for_another_session_or_with_the_historical_challenge() {
    let s = setup();
    let assigned = assign(&s).await;
    live(&s, 5, [0x31; 32]).await;
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: [0x77; 32],
    };
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope.to_canonical()).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    // A scope for another delivery.
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope.to_canonical()).await;
    assert_eq!(status, 404);
    // The historical delivery challenge is not a fresh live check.
    live(&s, 8, d.delivery.attestation_challenge).await;
    let (status, _) = post(&s.router, 8, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
    // A committed delivery of another Session: this daughter never opens a session or starts
    // work.
    let mut other = d.delivery.clone();
    other.manifest.seller_wallet = [0x55; 64];
    s.chain
        .0
        .lock()
        .unwrap()
        .committed
        .as_mut()
        .unwrap()
        .delivery = other.clone();
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&other)).await;
    assert_eq!(status, 404);
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
}

/// GOSH Sandbox §4 "Customer BYOP": the selection bound by the committed Terms (and so by
/// the Session's terms_sha256, with no separate Session flag) reaches the workload start.
#[tokio::test]
async fn the_committed_byop_selection_reaches_the_workload_start() {
    BYOP.with(|b| b.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    assert_eq!(d.delivery.manifest.terms_sha256, terms().sha256());
    live(&s, 5, [0x31; 32]).await;
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 1);
    // The parent is never reached: neither its signed IPv4 control-plane address nor the
    // assigning connection 1's peer, a different (NAT) address. IPv6 never leaves the lease.
    assert_eq!(
        *s.workload.byop.lock().unwrap(),
        Some(Some(Byop {
            parent: vec![[198, 51, 100, 7].into(), [203, 0, 113, 1].into()],
        }))
    );
}

/// Interfaces §2, §4.2, GOSH Sandbox §5 "Customer BYOP": both signers sign
/// Assignment.parent_addresses; an altered list fails signature verification, and a BYOP
/// Assignment without the parent's addresses is refused unconsumed until the same authorities
/// sign one with them.
#[tokio::test]
async fn byop_parent_addresses_are_signed_and_required() {
    BYOP.with(|b| b.set(true));
    let s = setup();
    post(&s.router, 1, "/v1/sandbox/attest", boot_request([0x22; 32])).await;
    let (_, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let good = assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap());
    let tampered = Assignment {
        parent_addresses: vec!["198.51.100.8".into()],
        ..good.clone()
    };
    let mut altered = submit(&good, &key(5), &key(4));
    let (from, to) = (good.to_canonical(), tampered.to_canonical());
    let at = altered.windows(from.len()).position(|w| w == from).unwrap();
    altered.splice(at..at + from.len(), to);
    let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", altered).await;
    assert_eq!((status, code(&body).as_str()), (401, "bad_signature"));
    let missing = Assignment {
        parent_addresses: Vec::new(),
        ..good.clone()
    };
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&missing, &key(5), &key(4)),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    // Unsorted or noncanonical literals are not an Assignment.
    for list in [
        &["2001:db8::7", "198.51.100.7"][..],
        &["198.51.100.07"],
        &["::ffff:198.51.100.7"],
    ] {
        let mut bad = submit(&good, &key(5), &key(4));
        let text = String::from_utf8(good.to_canonical()).unwrap().replace(
            &serde_json::to_string(&good.parent_addresses).unwrap(),
            &serde_json::to_string(&list).unwrap(),
        );
        let at = bad.windows(from.len()).position(|w| w == from).unwrap();
        bad.splice(at..at + from.len(), text.into_bytes());
        let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", bad).await;
        assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    }
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&good, &key(5), &key(4)),
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test(start_paused = true)]
async fn paid_end_stops_the_workload_and_ends_access() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 60).await;
    live(&s, 5, [0x31; 32]).await;
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_slice(&body).unwrap();
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let (_, body) = post(
        &s.router,
        5,
        "/v1/sandbox/session",
        access_submit(&scope, &access, &key(2)),
    )
    .await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let token: [u8; 32] = unhex(v["access_token"].as_str().unwrap())
        .try_into()
        .unwrap();
    assert!(s.lease.admit(ConnectionId(5), &token).is_some());
    tokio::time::sleep(std::time::Duration::from_secs(61)).await;
    tokio::time::timeout(std::time::Duration::from_secs(2), s.lease.terminated())
        .await
        .unwrap();
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
    assert!(s
        .lease
        .admit(ConnectionId(5), &token)
        .is_none_or(|authority| !authority.current()));
    let (status, _) = post(
        &s.router,
        9,
        "/v1/sandbox/attest",
        session_request([0x32; 32], &LEASE, "live"),
    )
    .await;
    assert_eq!(status, 503);
    let (status, _) = post(&s.router, 9, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
}

/// GOSH Sandbox S3: a chain reading with a known release cutoff before the paid end
/// stops the workload there; a stale reading neither extends the cutoff nor, after
/// the stop, re-establishes the authority.
#[tokio::test(start_paused = true)]
async fn a_known_cutoff_before_the_paid_end_stops_the_workload_and_ends_access() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    s.lease.observe(1_000, 1_000 + 60);
    s.lease.observe(1_000, 1_000 + 3_600);
    tokio::time::sleep(std::time::Duration::from_secs(59)).await;
    tokio::task::yield_now().await;
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 0);
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    tokio::time::timeout(std::time::Duration::from_secs(2), s.lease.terminated())
        .await
        .unwrap();
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
    s.lease.observe(1_000, 1_000 + 3_600);
    assert!(s
        .lease
        .admit(ConnectionId(5), &token)
        .is_none_or(|authority| !authority.current()));
    let (status, _) = post(
        &s.router,
        9,
        "/v1/sandbox/attest",
        session_request([0x32; 32], &LEASE, "live"),
    )
    .await;
    assert_eq!(status, 503);
    let (status, _) = post(&s.router, 9, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
}

/// Security Protocol S3/S6: the authenticated cutoff still ends the delivered daughter when
/// the customer has never opened a session or started a workload.
#[tokio::test(start_paused = true)]
async fn a_known_cutoff_ends_a_daughter_before_its_first_customer_session() {
    let s = setup();
    let assigned = assign(&s).await;
    deliver(&s, &assigned, 1_000 + 3_600).await;
    s.lease.observe(1_000, 1_000 + 60);
    s.lease.observe(1_000, 1_000 + 3_600);
    let (status, _) = post(&s.router, 5, "/v1/sandbox/attest", boot_request([0x30; 32])).await;
    assert_eq!(status, 200);
    tokio::time::sleep(std::time::Duration::from_secs(61)).await;
    let (status, _) = post(&s.router, 5, "/v1/sandbox/attest", boot_request([0x31; 32])).await;
    assert_eq!(status, 503, "a daughter attested after its known cutoff");
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
}

/// GOSH Sandbox S3, Security Protocol S6: after a known cutoff stops an inference lease,
/// repeated evidence retrieval, recovery-capsule release, session opening and workload
/// admission on the same instance are all refused, and none releases the capsule.
#[tokio::test(start_paused = true)]
async fn repeated_retrieval_capsule_and_admission_after_the_cutoff_are_refused() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x28; 32], &LEASE, "prepare"),
    )
    .await;
    assert_eq!(status, 200);
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let (status, _) = read(&s, &d, 5, "delivery", 0).await;
    assert_eq!(status, 200);
    s.lease.observe(1_000, 1_000 + 60);
    tokio::time::sleep(std::time::Duration::from_secs(61)).await;
    tokio::time::timeout(std::time::Duration::from_secs(2), s.lease.terminated())
        .await
        .unwrap();
    for _ in 0..3 {
        let (status, _) = read(&s, &d, 5, "delivery", 0).await;
        assert_eq!(status, 503, "evidence retrieved after the cutoff");
        let (status, body) = post(
            &s.router,
            5,
            "/v1/sandbox/session",
            access_submit(&scope, &access, &key(2)),
        )
        .await;
        assert_eq!(status, 503, "access accepted after the cutoff");
        assert!(!String::from_utf8_lossy(&body).contains("recovery_capsule"));
        let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
        assert_eq!(status, 503, "session opened after the cutoff");
        assert!(s
            .lease
            .admit(ConnectionId(5), &token)
            .is_none_or(|authority| !authority.current()));
        s.lease.observe(1_000, 1_000 + 3_600);
    }
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
}

/// Security Protocol S6: a stop that does not show the workload's termination leaves the lease
/// STOPPING, so the next stop ends the workload; once it is ended nothing stops it again.
#[tokio::test]
async fn a_stop_without_shown_termination_is_retried_by_the_next_stop() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    live(&s, 5, [0x31; 32]).await;
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200);
    s.workload.failing_stops.store(1, Ordering::SeqCst);
    s.lease.closed().await;
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
    assert!(s.lease.terminated().now_or_never().is_none());
    for body in [
        boot_request([0x32; 32]),
        session_request([0x32; 32], &LEASE, "live"),
    ] {
        let (status, _) = post(&s.router, 9, "/v1/sandbox/attest", body).await;
        assert_eq!(status, 503, "a STOPPING daughter returned an attestation");
    }
    s.lease.closed().await;
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 2);
    assert!(s.lease.terminated().now_or_never().is_some());
    s.lease.closed().await;
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 2);
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
}

/// The runsc stop blocks, so it runs off the async runtime: on the current-thread runtime of
/// this test, never on the test's own thread.
#[tokio::test]
async fn verified_close_stops_the_workload() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    live(&s, 5, [0x31; 32]).await;
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200);
    s.lease.closed().await;
    tokio::task::yield_now().await;
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
    assert_ne!(
        *s.workload.stop_thread.lock().unwrap(),
        Some(std::thread::current().id()),
        "the workload stop blocked the runtime thread"
    );
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
}

/// Opens the delivered session on `connection` and returns its parsed response.
async fn open(s: &Setup, d: &Delivered, connection: u64, challenge: [u8; 32]) -> Value {
    live(s, connection, challenge).await;
    let (status, body) = post(
        &s.router,
        connection,
        "/v1/sandbox/session",
        scope_body(&d.delivery),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).unwrap()
}

async fn token_of(s: &Setup, v: &Value, d: &Delivered, connection: u64) -> [u8; 32] {
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let body = access_submit(&scope, &access, &key(2));
    let response = post(&s.router, connection, "/v1/sandbox/session", body).await;
    let v: Value = serde_json::from_slice(&response.1).unwrap();
    unhex(v["access_token"].as_str().unwrap())
        .try_into()
        .unwrap()
}

/// The parent's RekeyAuthorization of the candidate openings retained on a connection.
fn authorization(
    d: &Delivered,
    previous: [u8; 32],
    generation: u64,
    boot: &AttestationOpening<Boot>,
    session: &AttestationOpening<Session>,
) -> RekeyAuthorization {
    let view = AppraisalView {
        decision_block: [0x90; 32],
        policies: vec![],
        admissions: vec![],
    };
    RekeyAuthorization {
        network: NETWORK,
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
        previous_binding_sha256: previous,
        generation,
        candidate_spki_sha256: boot.record.tls_spki_sha256,
        boot_challenge: boot.challenge,
        session_challenge: session.challenge,
        boot_sha256: boot.record.sha256(),
        session_sha256: session.record.sha256(),
        boot_view: view.clone(),
        session_view: view,
        recheck: None,
    }
}

/// Extensions X12.2: `{parent_signature,rekey_authorization}`.
fn rekey_body(authorization: &RekeyAuthorization, signer: &SigningKey) -> Vec<u8> {
    let mut o = format!(
        "{{\"parent_signature\":\"{}\",\"rekey_authorization\":",
        hex(&signer.sign(&authorization.sha256()).to_bytes())
    )
    .into_bytes();
    o.extend_from_slice(&authorization.to_canonical());
    o.push(b'}');
    o
}

/// The candidate Boot and rekey-purpose Session openings of `connection`.
async fn candidate(
    s: &Setup,
    connection: u64,
    challenges: ([u8; 32], [u8; 32]),
) -> (AttestationOpening<Boot>, AttestationOpening<Session>) {
    let (status, body) = post(
        &s.router,
        connection,
        "/v1/sandbox/attest",
        boot_request(challenges.0),
    )
    .await;
    assert_eq!(status, 200);
    let boot = AttestationOpening::<Boot>::from_canonical(&body).unwrap();
    assert_eq!(boot.challenge, challenges.0);
    let (status, body) = post(
        &s.router,
        connection,
        "/v1/sandbox/attest",
        session_request(challenges.1, &LEASE, "rekey"),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let session = AttestationOpening::<Session>::from_canonical(&body).unwrap();
    (boot, session)
}

/// The switch of a test transport whose connections from `first` on hold the candidate key.
fn from(first: u64) -> impl FnOnce() -> Result<ConnectionId, String> {
    move || Ok(ConnectionId(first))
}

/// Extensions X12, Interfaces §4.4, Security Protocol S5: a transport replacement suspends
/// private work at once, attests the candidate key only on evidence exchanges, consumes the
/// original parent's authorization once on `/assign` into a Rekey signed by the original
/// accounting key over its complete evidence, and serves the successor only after its native
/// commitment; the original delivery and evidence stay unchanged.
#[tokio::test]
async fn rekey_replaces_the_transport_and_keeps_the_original_evidence() {
    let s = setup();
    let new_endpoint = Origin::parse("https://198.51.100.9:8700").unwrap();
    // Only a live Session of the proved delivery is replaced.
    assert!(s
        .lease
        .begin_rekey([0x14; 32], new_endpoint, from(6))
        .is_err());
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    assert!(s
        .lease
        .begin_rekey([0x14; 32], new_endpoint, from(6))
        .is_err());
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    assert!(s.lease.admit(ConnectionId(5), &token).is_some());
    // No rekey-purpose appraisal without a suspended exchange.
    let (status, _) = post(
        &s.router,
        8,
        "/v1/sandbox/attest",
        session_request([0x70; 32], &LEASE, "rekey"),
    )
    .await;
    assert_eq!(status, 404);
    // A same-key reconnect is not a replacement.
    assert!(s
        .lease
        .begin_rekey(boot().tls_spki_sha256, boot().endpoint, from(6))
        .is_err());
    // A switch that cannot serve the candidate key changes nothing.
    assert!(s
        .lease
        .begin_rekey([0x14; 32], new_endpoint, || Err("no key".to_owned()))
        .is_err());
    assert!(s.lease.admit(ConnectionId(5), &token).is_some());
    // Connections from 6 on hold the candidate key.
    s.lease
        .begin_rekey([0x14; 32], new_endpoint, from(6))
        .unwrap();
    // Private work ends at once: the token, live appraisal and Access.
    assert!(s.lease.admit(ConnectionId(5), &token).is_none());
    // A connection under the previous key takes no part in the successor exchange.
    let (status, _) = post(
        &s.router,
        5,
        "/v1/sandbox/attest",
        session_request([0x6e; 32], &LEASE, "rekey"),
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = post(
        &s.router,
        9,
        "/v1/sandbox/attest",
        session_request([0x6f; 32], &LEASE, "live"),
    )
    .await;
    assert_eq!(status, 404);
    // Only boot_sha256, tls_spki_sha256 and endpoint change.
    let (b, sess) = candidate(&s, 8, ([0x71; 32], [0x72; 32])).await;
    let mut boot2 = boot();
    boot2.tls_spki_sha256 = [0x14; 32];
    boot2.endpoint = new_endpoint;
    assert_eq!(b.record, boot2);
    let original = &d.delivery.manifest;
    let mut session2 = original.clone();
    session2.boot_sha256 = boot2.sha256();
    session2.tls_spki_sha256 = [0x14; 32];
    session2.endpoint = new_endpoint;
    assert_eq!(sess.record, session2);
    assert_eq!(
        b.evidence,
        sbc3::report_data(sbc3::STAGE_BOOT, &[0x71; 32], &boot2.sha256()).to_vec()
    );
    assert_eq!(
        sess.evidence,
        sbc3::report_data(sbc3::STAGE_SESSION, &[0x72; 32], &session2.sha256()).to_vec()
    );
    let good = authorization(&d, d.delivery.sha256(), 1, &b, &sess);
    // Not the original parent's key; another generation or predecessor; another
    // connection's openings.
    let refusals = [
        (8, rekey_body(&good, &key(6)), 401),
        (
            8,
            rekey_body(
                &authorization(&d, d.delivery.sha256(), 2, &b, &sess),
                &key(5),
            ),
            400,
        ),
        (
            8,
            rekey_body(&authorization(&d, [7; 32], 1, &b, &sess), &key(5)),
            400,
        ),
        (10, rekey_body(&good, &key(5)), 400),
    ];
    for (connection, body, expected) in refusals {
        let (status, _) = post(&s.router, connection, "/v1/sandbox/assign", body).await;
        assert_eq!(status, expected);
    }
    let (status, reply) = post(
        &s.router,
        8,
        "/v1/sandbox/assign",
        rekey_body(&good, &key(5)),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&reply));
    let v: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 2);
    let record = Rekey::from_canonical(&serde_json::to_vec(&v["record"]).unwrap()).unwrap();
    let evidence = RekeyEvidence {
        boot: b.clone(),
        session: sess.clone(),
        authorization: good.clone(),
        parent_signature: key(5).sign(&good.sha256()).to_bytes(),
    };
    assert_eq!(
        record,
        Rekey {
            network: NETWORK,
            lease: LEASE,
            delivery_sha256: d.delivery.sha256(),
            previous_binding_sha256: d.delivery.sha256(),
            generation: 1,
            boot_sha256: boot2.sha256(),
            session_sha256: session2.sha256(),
            evidence_sha256: evidence.sha256(),
        }
    );
    let signature: [u8; 64] = unhex(v["signature"].as_str().unwrap()).try_into().unwrap();
    assert!(sandbox_records::crypto::verify_strict(
        &original.accounting_pubkey,
        &record.sha256(),
        &signature
    ));
    // The identical request returns the same result; another one waits for the commitment.
    let (status, again) = post(
        &s.router,
        8,
        "/v1/sandbox/assign",
        rekey_body(&good, &key(5)),
    )
    .await;
    assert_eq!((status, again), (200, reply.clone()));
    let other = authorization(&d, d.delivery.sha256(), 1, &b, &sess);
    let (status, _) = post(
        &s.router,
        8,
        "/v1/sandbox/assign",
        rekey_body(&other, &key(7)),
    )
    .await;
    assert_eq!(status, 503);
    assert!(s
        .lease
        .begin_rekey([0x15; 32], new_endpoint, from(11))
        .is_err());
    // Not yet committed natively: no private access on the successor.
    s.lease.rekey_committed(&[0x99; 32]);
    let (status, _) = post(
        &s.router,
        7,
        "/v1/sandbox/attest",
        session_request([0x41; 32], &LEASE, "live"),
    )
    .await;
    assert_eq!(status, 404);
    // The order's committed binding makes it current.
    s.chain.0.lock().unwrap().rekey = Some((1, record.sha256()));
    s.lease.follow_rekey().await;
    let (status, body) = post(&s.router, 7, "/v1/sandbox/attest", boot_request([0x40; 32])).await;
    assert_eq!(status, 200);
    let current = AttestationOpening::<Boot>::from_canonical(&body).unwrap();
    assert_eq!(current.record.tls_spki_sha256, [0x14; 32]);
    // A connection under the superseded key gets no private access.
    let (status, _) = post(
        &s.router,
        5,
        "/v1/sandbox/attest",
        session_request([0x42; 32], &LEASE, "live"),
    )
    .await;
    assert_eq!(status, 404);
    let v = open(&s, &d, 7, [0x41; 32]).await;
    assert_eq!(v["current_generation"], "1");
    assert_eq!(v["current_binding_sha256"], hex(&record.sha256()));
    let (status, body) = read(&s, &d, 7, "rekey", 1).await;
    assert_eq!(status, 200);
    assert_eq!(
        RekeyOpening::from_canonical(&body).unwrap(),
        RekeyOpening {
            record,
            signature,
            evidence
        }
    );
    let delivery = Delivery::from_canonical(&serde_json::to_vec(&v["delivery"]).unwrap()).unwrap();
    assert_eq!(delivery, d.delivery);
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    assert_eq!(access.tls_spki_sha256, [0x14; 32]);
    let token = token_of(&s, &v, &d, 7).await;
    assert!(s.lease.admit(ConnectionId(7), &token).is_some());
    // Never back to a superseded key, nor the current one again; the next generation follows.
    for spki in [boot().tls_spki_sha256, [0x14; 32]] {
        assert!(s.lease.begin_rekey(spki, new_endpoint, from(11)).is_err());
    }
    s.lease
        .begin_rekey([0x15; 32], new_endpoint, from(11))
        .unwrap();
    let (b2, sess2) = candidate(&s, 11, ([0x73; 32], [0x74; 32])).await;
    let next = authorization(&d, record.sha256(), 2, &b2, &sess2);
    let (status, _) = post(
        &s.router,
        11,
        "/v1/sandbox/assign",
        rekey_body(&next, &key(5)),
    )
    .await;
    assert_eq!(status, 200);
    // A stopped lease is never replaced.
    s.lease.closed().await;
    assert!(s
        .lease
        .begin_rekey([0x16; 32], new_endpoint, from(12))
        .is_err());
}

/// Test appraisal of the test attestor's evidence: the report is its REPORT_DATA, so only the
/// REPORT_DATA comparison is real; the daughter facts are the Boot's (never hardware trust).
struct EchoAppraiser;

impl Appraiser for EchoAppraiser {
    fn appraise(
        &self,
        evidence: &[u8],
        _collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter> {
        (evidence == report_data).then(|| Daughter {
            release: boot().daughter_release,
            csp_id: Some(vec![1, 2]),
            hw_identity: [0; 32],
        })
    }
    fn view(&self, decision_block: &[u8; 32]) -> Option<AppraisalView> {
        Some(view(*decision_block))
    }
}

/// The supervisor's certificate: one fixed leaf.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// The supervisor's real TLS listener (`serve`) with the certificate of `key` (PKCS#8) for the
/// Boot endpoint's IP, issued by `ca`.
async fn listen(s: &Setup, ca: &(Certificate, KeyPair), key: &[u8]) -> SocketAddr {
    listen_task(s, ca, key).await.0
}

async fn listen_task(
    s: &Setup,
    ca: &(Certificate, KeyPair),
    key: &[u8],
) -> (SocketAddr, tokio::task::JoinHandle<Result<(), String>>) {
    let pair = KeyPair::try_from(key).unwrap();
    let leaf = CertificateParams::new(vec![boot().endpoint.0.to_string()])
        .unwrap()
        .signed_by(&pair, &ca.0, &ca.1)
        .unwrap();
    let signing = rustls::crypto::ring::sign::any_supported_type(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(key.to_vec().into()),
    )
    .unwrap();
    let certified = Arc::new(CertifiedKey::new(vec![leaf.der().clone()], signing));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(serve_lease(
        listener,
        Transport::new(Arc::new(Fixed(certified))).unwrap(),
        s.router.clone(),
        s.lease.clone(),
    ));
    (address, task)
}

/// Security Protocol S6: terminal close ends the live transport and lets the supervisor exit.
#[tokio::test]
async fn terminal_close_releases_the_tls_socket_and_listener() {
    let s = setup();
    let assigned = assign(&s).await;
    let delivery = deliver(&s, &assigned, 1_000 + 3_600).await;
    open(&s, &delivery, 5, [0x31; 32]).await;
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = (ca.self_signed(&ca_key).unwrap(), ca_key);
    let (address, server) = listen_task(&s, &ca, &tls_key().0).await;
    let tls = Tls::new(&[ca.0.der().to_vec()]).unwrap();
    let mut client = tls.open_at(address, boot().endpoint.0).await.unwrap();
    let headers = [("content-type", "application/json".to_owned())];
    let attest = |challenge| {
        (
            http::Method::POST,
            "/v1/sandbox/attest",
            boot_request(challenge),
        )
    };
    let (method, path, body) = attest([0x32; 32]);
    assert_eq!(
        call(&mut client, method, path, &headers, body)
            .await
            .unwrap()
            .0,
        200
    );

    s.lease.closed().await;
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 1);
    tokio::time::timeout(std::time::Duration::from_secs(2), server)
        .await
        .expect("the supervisor did not exit after successful teardown")
        .unwrap()
        .unwrap();
    let (method, path, body) = attest([0x33; 32]);
    assert!(matches!(
        call(&mut client, method, path, &headers, body).await,
        Err(sandbox_client::Error::Transport(_))
    ));
    assert!(tokio::net::TcpStream::connect(address).await.is_err());
}

#[derive(Clone, Copy)]
enum ShutdownAt {
    Closed,
    Retirement,
}

/// A proved lifecycle snapshot and K3 history. The follower gets one order read and then
/// receives no more usable chain evidence, even when local teardown needs another attempt.
struct ShutdownEvents {
    order: A64,
    history: Mutex<Option<Vec<events::Proved>>>,
    k3: A64,
    releases: Vec<events::Proved>,
}

#[async_trait]
impl Events for ShutdownEvents {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        match account {
            a if *a == self.order && name.is_none() => self
                .history
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| "no further order reading".to_owned()),
            a if *a == self.k3 && name.is_none() => Ok(self.releases.clone()),
            _ => Ok(Vec::new()),
        }
    }

    async fn newest_block_time(&self) -> Result<u64, String> {
        Ok(1_001)
    }
}

/// The funded order's creation event and its linked K1 deploy input.
fn shutdown_order(release: &NetworkRelease, terms: &Terms) -> (A64, events::Proved) {
    let init = OrderInit {
        network: release.network,
        market_package_vector: release.market_package_vector,
        terms: terms.clone(),
    }
    .to_canonical();
    let init_hash = sandbox_records::crypto::blake3(&init);
    let nonce = [9; 32];
    let salt = sbc3::order_salt(&nonce);
    let order = sbc3::order_address(
        &release.order_package,
        &terms.customer_pubkey,
        &nonce,
        &init_hash,
    );
    let mut body = b"ACDP\0\0\0\0".to_vec();
    for field in [
        &release.order_selected_code_id,
        &release.order_package,
        &release.order_code_hash,
        &release.order_descriptor_hash,
        &terms.customer_pubkey,
        &init_hash,
        &[0; 32],
        &[0; 32],
    ] {
        body.extend_from_slice(field);
    }
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    body.extend_from_slice(&(init.len() as u32).to_le_bytes());
    body.extend_from_slice(&[0; 16]);
    body.extend_from_slice(&salt);
    body.extend_from_slice(&init);
    let mut event = events::event(
        &order,
        ORDER_CREATED,
        &[
            ("rent".into(), "u128", terms.rent().unwrap().to_string()),
            events::data("terms_sha256", &terms.sha256()),
        ],
        1,
    );
    event.topics.push(hex(&release.order_package));
    let inbound = Inbound {
        hash: [0xfe; 32],
        source: None,
        destination: (
            order[..32].try_into().unwrap(),
            order[32..].try_into().unwrap(),
        ),
        signer: Some(terms.customer_pubkey),
        method_id: 0,
        deploy: true,
        body,
        event_index: 0,
    };
    (order, (event, inbound))
}

fn shutdown_delivery(d: &Delivered, ends_at: u64, rent: u128) -> events::Proved {
    let manifest = &d.delivery.manifest;
    let seller = manifest.seller_wallet;
    let address = format!("{}:{}", hex(&seller[..32]), hex(&seller[32..]));
    let event = events::event(
        &manifest.lease,
        LEASE_DELIVERED,
        &[
            events::data("data_sha256", &d.delivery.sha256()),
            events::num("ends_at", ends_at),
            ("rent".into(), "u128", rent.to_string()),
            ("seller_wallet".into(), "address", address),
            events::num("starts_at", 1_000),
        ],
        2,
    );
    let opening = d.delivery.to_canonical();
    let carrier = sbc3::Carrier {
        registration: sbc3::Registration(registration()),
        certificate: d.carrier[sbc3::REGISTRATION_LEN + 8..].try_into().unwrap(),
        delivery: Some(&opening),
    }
    .encode();
    let mut body = (carrier.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(&carrier);
    let inbound = events::internal(&seller, &manifest.lease, "stream.invoice", body);
    (event, inbound)
}

async fn lifecycle_teardown(trigger: ShutdownAt, failing_stops: usize) {
    let s = setup();
    let release = NetworkRelease {
        network: NETWORK,
        market_package_vector: [2; sbc3::VECTOR_LEN],
        service_package: [3; 32],
        order_package: [4; 32],
        sponsor: [0; 64],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    };
    let seller = release
        .seller_wallet(&key(9).verifying_key().to_bytes())
        .unwrap();
    let terms = Terms {
        seller_wallet: seller,
        ..terms()
    };
    let (order, created) = shutdown_order(&release, &terms);
    {
        let mut facts = s.chain.0.lock().unwrap();
        facts.order_address = Some(order);
        facts.seller_wallet = Some(seller);
        facts.pending.as_mut().unwrap().terms = terms.clone();
    }
    let assigned = assign_order(
        &s,
        Assignment {
            lease: order,
            seller_wallet: seller,
            terms_sha256: terms.sha256(),
            ..assignment([0; 32])
        },
    )
    .await;
    let paid_end = 1_000 + 3_600;
    let d = deliver(&s, &assigned, paid_end).await;
    let (status, body) = post(
        &s.router,
        5,
        "/v1/sandbox/attest",
        session_for([0x31; 32], &order, &seller, &terms.sha256(), "live"),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert!(s.workload.running.load(Ordering::SeqCst));

    let mut history = vec![
        created,
        shutdown_delivery(&d, paid_end, terms.rent().unwrap()),
    ];
    let daughter = boot().daughter_release;
    let k3 = code_store(&release).unwrap();
    let mut releases = vec![events::daughter_admitted(
        &k3,
        &daughter,
        &[0x71; 32],
        "snp",
        Some([0x72; 32]),
    )];
    match trigger {
        ShutdownAt::Closed => {
            let event = events::event(
                &order,
                LEASE_CLOSED,
                &[
                    events::num("closed_at", 1_001),
                    events::num("delivered", 1),
                    ("refund".into(), "u128", "0".into()),
                ],
                3,
            );
            let wallet = sbc3::wallet(
                &release.network,
                &release.market_package_vector,
                &terms.customer_pubkey,
            )
            .unwrap();
            let inbound = events::internal(
                &wallet,
                &order,
                "sandbox.close",
                events::abi(&serde_json::json!({})),
            );
            history.push((event, inbound));
        }
        ShutdownAt::Retirement => releases.push(events::daughter_retiring(&k3, &daughter, 1_002)),
    }
    let chain = ProvedChain::new(
        release,
        daughter,
        ShutdownEvents {
            order,
            history: Mutex::new(Some(history)),
            k3,
            releases,
        },
    );

    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = (ca.self_signed(&ca_key).unwrap(), ca_key);
    let (address, server) = listen_task(&s, &ca, &tls_key().0).await;
    let tls = Tls::new(&[ca.0.der().to_vec()]).unwrap();
    let mut client = tls.open_at(address, boot().endpoint.0).await.unwrap();
    let headers = [("content-type", "application/json".to_owned())];
    let result = call(
        &mut client,
        http::Method::POST,
        "/v1/sandbox/attest",
        &headers,
        boot_request([0x32; 32]),
    )
    .await;
    assert_eq!(result.unwrap().0, 200);

    let (allow_stop, wait_for_release) = mpsc::channel();
    *s.workload.retry_gate.lock().unwrap() = Some(wait_for_release);
    s.workload
        .failing_stops
        .store(failing_stops, Ordering::SeqCst);
    let lease = s.lease.clone();
    let follower =
        tokio::spawn(async move { chain.follow(lease, Duration::from_millis(10)).await });
    let wait = Duration::from_secs(5);
    tokio::time::timeout(wait, s.lease.stopping())
        .await
        .expect("verified lifecycle did not reach STOPPING");
    tokio::time::timeout(wait, s.workload.first_stop_failed.notified())
        .await
        .expect("the first local stop did not fail");
    assert!(s.workload.running.load(Ordering::SeqCst));
    assert!(s.lease.terminated().now_or_never().is_none());
    let (status, _) = post(&s.router, 9, "/v1/sandbox/attest", boot_request([0x33; 32])).await;
    assert_eq!(status, 503);
    tokio::time::timeout(wait, async {
        while tokio::net::TcpStream::connect(address).await.is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("public listener stayed open during STOPPING");
    let result = tokio::time::timeout(
        wait,
        call(
            &mut client,
            http::Method::POST,
            "/v1/sandbox/attest",
            &headers,
            boot_request([0x34; 32]),
        ),
    )
    .await
    .expect("TLS connection stayed open during STOPPING");
    assert!(matches!(result, Err(sandbox_client::Error::Transport(_))));
    tokio::time::timeout(wait, s.workload.retry_entered.notified())
        .await
        .expect("production shutdown never retried the local stop");
    assert!(
        !server.is_finished(),
        "shutdown finished while the workload was still running"
    );
    assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 2);
    allow_stop.send(()).unwrap();

    let result = tokio::time::timeout(wait, server)
        .await
        .expect("shutdown did not resolve after the local stop retry")
        .unwrap();
    if failing_stops == 1 {
        result.unwrap();
        assert!(!s.workload.running.load(Ordering::SeqCst));
        assert!(s.lease.terminated().now_or_never().is_some());
    } else {
        let failure = result.expect_err("shutdown succeeded without proved termination");
        assert!(
            failure.contains("broken machine") && failure.contains("termination not shown"),
            "{failure}"
        );
        assert!(s.workload.running.load(Ordering::SeqCst));
        assert!(s.lease.terminated().now_or_never().is_none());
        s.lease.closed().await;
        assert_eq!(s.workload.stopped.load(Ordering::SeqCst), 2);
    }
    follower.abort();
}

#[tokio::test]
async fn lifecycle_retries_teardown_after_verified_closed() {
    lifecycle_teardown(ShutdownAt::Closed, 1).await;
}

#[tokio::test]
async fn lifecycle_retries_teardown_at_an_authenticated_cutoff_without_more_chain_changes() {
    lifecycle_teardown(ShutdownAt::Retirement, 1).await;
}

#[tokio::test]
async fn lifecycle_reports_persistent_failure_without_claiming_termination() {
    lifecycle_teardown(ShutdownAt::Closed, 2).await;
}

fn committed(d: &Delivered, ends_at: u64) -> CustomerDelivery {
    CustomerDelivery {
        delivered: tee_seller::sandbox::Delivered {
            seller_wallet: SELLER,
            digest: d.delivery.sha256(),
            starts_at: 1_000,
            ends_at,
            rent: 300,
        },
        delivery: d.delivery.clone(),
        delivery_bytes: d.delivery.to_canonical(),
        carrier: d.carrier.clone().try_into().unwrap(),
        registration: sbc3::Registration(d.carrier[..sbc3::REGISTRATION_LEN].try_into().unwrap()),
    }
}

/// The customer's fresh live Session and session response on `exchange`; the checked Access.
async fn customer_offer(
    exchange: &mut sandbox_client::connection::TlsExchange,
    committed: &CustomerDelivery,
    scope: &Scope,
) -> sandbox_client::Result<Access> {
    let json = [("content-type", "application/json".to_owned())];
    let challenge = [0x31; 32];
    let request = session::attest_request(committed, &challenge);
    let (status, body) = call(
        &mut *exchange,
        http::Method::POST,
        "/v1/sandbox/attest",
        &json,
        request,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    let live = session::attest_response(&body, &challenge).unwrap();
    let (status, body) = call(
        &mut *exchange,
        http::Method::POST,
        "/v1/sandbox/session",
        &json,
        scope.to_canonical(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let offer = session::offer(&body).unwrap();
    let openings = session::read_openings(&mut *exchange, scope, &offer, &live).await?;
    let spki = sandbox_client::connection::Exchange::spki_sha256(exchange);
    session::check_offer(
        committed,
        scope,
        &offer,
        &openings,
        &live,
        &spki,
        &EchoAppraiser,
        None,
    )
}

/// Interfaces §§2, 4.2-4.3 over the supervisor's real TLS listener and the real TLS clients: the
/// parent's connection validates the certificate for the Origin's IP, reports the actual leaf key
/// that the verified Boot attests and carries Boot, assignment and Session on that one
/// connection; the customer's fresh connection opens the session and signs Access for that key.
/// A peer with another key, under a valid certificate for the same IP, is refused by both.
#[tokio::test]
async fn the_parent_and_the_customer_reach_the_supervisor_over_tls_pinned_to_the_attested_key() {
    let s = setup();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = (ca.self_signed(&ca_key).unwrap(), ca_key);
    let roots = [ca.0.der().to_vec()];
    let address = listen(&s, &ca, &tls_key().0).await;
    let other = listen(&s, &ca, &KeyPair::generate().unwrap().serialize_der()).await;
    let ip = boot().endpoint.0;
    let tls = Tls::new(&roots).unwrap();
    let scope = |spki_sha256| BootScope {
        network: NETWORK,
        placement: boot().placement,
        release: boot().daughter_release,
        profile: profile(),
        endpoint: boot().endpoint,
        spki_sha256,
    };
    let boot_challenge = [0x22; 32];

    // Another key: its Boot does not attest the actual connection.
    let mut impostor = tls.open_at(other, ip).await.unwrap();
    let response = impostor
        .post(
            "/v1/sandbox/attest",
            daughter::boot_request(&boot_challenge),
        )
        .await
        .unwrap();
    let actual = Connection::spki_sha256(&impostor);
    assert_ne!(actual, boot().tls_spki_sha256);
    assert!(daughter::check_boot(
        &response,
        &boot_challenge,
        &scope(actual),
        &EchoAppraiser,
        None
    )
    .is_none());

    // The parent: Boot, the assignment and the Session on one connection.
    let mut parent = tls.open_at(address, ip).await.unwrap();
    let actual = Connection::spki_sha256(&parent);
    assert_eq!(actual, boot().tls_spki_sha256);
    let response = parent
        .post(
            "/v1/sandbox/attest",
            daughter::boot_request(&boot_challenge),
        )
        .await
        .unwrap();
    let boot_opening = daughter::check_boot(
        &response,
        &boot_challenge,
        &scope(actual),
        &EchoAppraiser,
        None,
    )
    .expect("the verified Boot attests the connection's key");
    let response = parent
        .post("/v1/sandbox/assign", assign_scope())
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&response).unwrap();
    let a = assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap());
    let submitted = parent
        .post("/v1/sandbox/assign", submit(&a, &key(5), &key(4)))
        .await;
    assert_eq!(submitted.as_deref(), Some(&b"{}"[..]));
    // A refusal is no success: the replay does not assign again.
    assert_eq!(
        parent
            .post("/v1/sandbox/assign", submit(&a, &key(5), &key(4)))
            .await,
        None
    );
    let session_challenge = [0x25; 32];
    let response = parent
        .post(
            "/v1/sandbox/attest",
            session_request(session_challenge, &LEASE, "delivery"),
        )
        .await
        .unwrap();
    let session_opening =
        daughter::attest_response::<Session>(&response, &session_challenge).unwrap();
    assert_eq!(session_opening.record.tls_spki_sha256, actual);
    let assigned = Assigned {
        boot: boot_opening,
        parent_signature: key(5).sign(&a.sha256()).to_bytes(),
        assignment_signature: key(4).sign(&a.sha256()).to_bytes(),
        assignment: a,
    };
    let ends_at = 1_000 + 3_600;
    let d = commit(&s, &assigned, session_opening, ends_at);
    // Extensions X12.2: the evidence handoff on the parent's assigning connection.
    assert!(parent
        .post("/v1/sandbox/assign", d.handoff.clone())
        .await
        .is_some());
    let committed = committed(&d, ends_at);
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };

    // The customer: a fresh connection, the session and the signed Access.
    let mut customer = tls.open_at(address, ip).await.unwrap();
    let access = customer_offer(&mut customer, &committed, &scope)
        .await
        .unwrap();
    assert_eq!(access.tls_spki_sha256, boot().tls_spki_sha256);
    let submit =
        session::submit_request(&scope, &access, &key(2).sign(&access.sha256()).to_bytes());
    let json = [("content-type", "application/json".to_owned())];
    let (status, body) = call(
        &mut customer,
        http::Method::POST,
        "/v1/sandbox/session",
        &json,
        submit,
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    session::token(&body, false).unwrap();
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 1);

    // Another key: the customer refuses before signing Access.
    let mut impostor = tls.open_at(other, ip).await.unwrap();
    assert_eq!(
        customer_offer(&mut impostor, &committed, &scope).await,
        Err(sandbox_client::Error::Unverified("live attestation"))
    );
}

/// A setup whose daughter has this Boot and these observed resources.
fn setup_with(boot: Boot, observed: Profile) -> Setup {
    let s = setup();
    let lease = Lease::new(
        boot,
        observed,
        artifacts(),
        collateral(),
        Arc::new(EchoAttestor),
        s.chain.clone(),
        s.workload.clone(),
    )
    .unwrap();
    Setup {
        router: lease.clone().router(),
        lease,
        chain: s.chain,
        workload: s.workload,
    }
}

fn scope_of(terms: &Terms, seller: &[u8; 64]) -> Vec<u8> {
    format!(
        "{{\"lease\":\"{}\",\"seller_wallet\":\"{}\",\"terms_sha256\":\"{}\"}}",
        hex(&LEASE),
        hex(seller),
        hex(&terms.sha256())
    )
    .into_bytes()
}

/// GOSH Sandbox §3 and Interfaces §2 "Check observed resources suffice": no assignment
/// challenge for a seller other than the one the Terms select, or for a requested profile the
/// observed resources do not reach.
#[tokio::test]
async fn assignment_needs_the_selected_seller_and_the_observed_resources() {
    let s = setup();
    // The Terms select SELLER: another seller's scope is refused.
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        scope_of(&terms(), &[0x55; 64]),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    // The Terms select another seller: SELLER's scope is refused.
    let mut other = terms();
    other.seller_wallet = [0x55; 64];
    s.chain.0.lock().unwrap().pending = Some(PendingOrder {
        terms: other.clone(),
        chain_time_s: 1_000,
    });
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        scope_of(&other, &SELLER),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    let small = Profile {
        vcpu: 1,
        ..profile()
    };
    let s = setup_with(boot(), small);
    let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
}

/// GOSH Sandbox §3: the Assignment is co-signed by the measured parent and the
/// original allocation authority; an unknown parent registration, or a module placement whose
/// ordering wallet key is unknown, leaves it unassigned.
#[tokio::test]
async fn assignment_needs_a_known_parent_and_allocation_authority() {
    let s = setup();
    let other = [0x54; 64];
    let terms = Terms {
        seller_wallet: other,
        ..terms()
    };
    s.chain.0.lock().unwrap().pending = Some(PendingOrder {
        terms: terms.clone(),
        chain_time_s: 1_000,
    });
    post(&s.router, 1, "/v1/sandbox/attest", boot_request([0x22; 32])).await;
    let (_, body) = post(&s.router, 1, "/v1/sandbox/assign", scope_of(&terms, &other)).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let a = Assignment {
        seller_wallet: other,
        terms_sha256: terms.sha256(),
        ..assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap())
    };
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&a, &key(5), &key(4)),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    let module = module_boot();
    let s = setup_with(module.clone(), profile());
    post(&s.router, 1, "/v1/sandbox/attest", boot_request([0x22; 32])).await;
    let (_, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let a = Assignment {
        allocation: module.placement.sha256(),
        boot_sha256: module.sha256(),
        ..assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap())
    };
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&a, &key(5), &key(4)),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    // Unassigned: no Session attestation.
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x23; 32], &LEASE, "delivery"),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
}

/// Interfaces §4: the routes take exact JSON without a query on an identified connection.
#[tokio::test]
async fn requests_without_json_or_with_a_query_or_connection_are_refused() {
    let s = setup();
    for (uri, content_type, connection, expected) in [
        ("/v1/sandbox/attest", "text/plain", true, (400, "malformed")),
        (
            "/v1/sandbox/attest?x=1",
            "application/json",
            true,
            (400, "malformed"),
        ),
        (
            "/v1/sandbox/attest",
            "application/json",
            false,
            (503, "not_ready"),
        ),
    ] {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", content_type)
            .body(Body::from(boot_request([0x22; 32])))
            .unwrap();
        if connection {
            request.extensions_mut().insert(ConnectionId(1));
        }
        let response = s.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!((status, code(&body).as_str()), expected, "{uri}");
    }
}

/// GOSH Sandbox §4 SBC3 and Interfaces §4.3: no session for a carrier that does not certify
/// the delivered Delivery under the stamped parent key, for another lease, or when the Session
/// opening the Delivery names is not one the parent took on its assigning connection.
#[tokio::test]
async fn no_session_for_a_bad_carrier_another_lease_or_an_unretained_opening() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    live(&s, 5, [0x31; 32]).await;
    let last = d.carrier.len() - 1;
    s.chain
        .0
        .lock()
        .unwrap()
        .committed
        .as_mut()
        .unwrap()
        .carrier[last] ^= 1;
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    s.chain
        .0
        .lock()
        .unwrap()
        .committed
        .as_mut()
        .unwrap()
        .carrier[last] ^= 1;
    let other = Scope {
        lease: [0x5f; 64],
        delivery_sha256: d.delivery.sha256(),
    };
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", other.to_canonical()).await;
    assert_eq!((status, code(&body).as_str()), (404, "not_found"));
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
    // A Session opening taken on another connection is not a retained original.
    let s = setup();
    let assigned = assign(&s).await;
    let challenge = [0x24; 32];
    let (_, body) = post(
        &s.router,
        2,
        "/v1/sandbox/attest",
        session_request(challenge, &LEASE, "live"),
    )
    .await;
    let d = commit(&s, &assigned, opening(challenge, &body), 1_000 + 3_600);
    live(&s, 5, [0x31; 32]).await;
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    assert_eq!(s.workload.started.load(Ordering::SeqCst), 0);
}

/// Interfaces §4.3: the Access names exactly the outstanding scoped challenge of this
/// connection; another challenge or scope is refused and issues no token.
#[tokio::test]
async fn access_for_another_challenge_or_scope_is_refused() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let other_scope = Scope {
        delivery_sha256: [0x77; 32],
        ..scope
    };
    for (scope, access) in [
        (
            scope,
            Access {
                challenge: [0x33; 32],
                ..access
            },
        ),
        (
            scope,
            Access {
                tls_spki_sha256: [0x34; 32],
                ..access
            },
        ),
        (
            other_scope,
            Access {
                request_sha256: other_scope.sha256(),
                ..access
            },
        ),
    ] {
        let (status, body) = post(
            &s.router,
            5,
            "/v1/sandbox/session",
            access_submit(&scope, &access, &key(2)),
        )
        .await;
        assert_eq!((status, code(&body).as_str()), (400, "malformed"));
    }
    // The outstanding challenge was not consumed by the refusals.
    let (status, _) = post(
        &s.router,
        5,
        "/v1/sandbox/session",
        access_submit(&scope, &access, &key(2)),
    )
    .await;
    assert_eq!(status, 200);
}

/// A workload whose `start` waits on barriers and that, like `Runsc`, has no run to stop
/// until `start` has stored it.
struct StartGatedWorkload {
    entered: std::sync::Barrier,
    release: std::sync::Barrier,
    running: Mutex<bool>,
}

impl Workload for StartGatedWorkload {
    fn start(&self, _requested: &Profile, _byop: Option<&Byop>) -> Result<(), String> {
        self.entered.wait();
        self.release.wait();
        *self.running.lock().unwrap() = true;
        Ok(())
    }
    fn stop(&self) -> Result<(), String> {
        *self.running.lock().unwrap() = false;
        Ok(())
    }
}

/// GOSH Sandbox §5 "At paid expiry or verified CLOSED stop workload": a verified CLOSED
/// that lands while the first session starts the workload leaves no workload running.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_verified_close_during_the_workload_start_stops_the_workload() {
    let chain = Arc::new(TestChain::default());
    chain.0.lock().unwrap().pending = Some(PendingOrder {
        terms: terms(),
        chain_time_s: 1_000,
    });
    let gated = Arc::new(StartGatedWorkload {
        entered: std::sync::Barrier::new(2),
        release: std::sync::Barrier::new(2),
        running: Mutex::new(false),
    });
    let lease = Lease::new(
        boot(),
        profile(),
        artifacts(),
        collateral(),
        Arc::new(EchoAttestor),
        chain.clone(),
        gated.clone(),
    )
    .unwrap();
    let s = Setup {
        router: lease.clone().router(),
        lease,
        chain,
        workload: Arc::new(TestWorkload::default()),
    };
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    live(&s, 5, [0x31; 32]).await;
    let router = s.router.clone();
    let body = scope_body(&d.delivery);
    let session = tokio::spawn(async move { post(&router, 5, "/v1/sandbox/session", body).await });
    let gate = gated.clone();
    tokio::task::spawn_blocking(move || {
        gate.entered.wait();
    })
    .await
    .unwrap();
    // The verified CLOSED (`ProvedChain::follow`) lands while `start` runs.
    s.lease.closed().await;
    assert!(s.lease.terminated().now_or_never().is_none());
    let gate = gated.clone();
    tokio::task::spawn_blocking(move || {
        gate.release.wait();
    })
    .await
    .unwrap();
    let (status, _) = session.await.unwrap();
    assert_eq!(status, 503);
    assert!(s.lease.terminated().now_or_never().is_some());
    assert!(
        !*gated.running.lock().unwrap(),
        "the workload still runs after the verified CLOSED stopped the lease"
    );
}

/// Interfaces §4.2: each purpose is scoped. Prepare is the inference preparation alone, delivery
/// is the parent's original on the assigning connection, live is any fresh appraisal, and the X12
/// rekey exchange is not served by this route. A base lease has nothing to prepare.
#[tokio::test]
async fn session_purposes_are_scoped() {
    let s = setup();
    assign(&s).await;
    for (connection, purpose, expected) in [
        (1, "prepare", 404),
        (1, "rekey", 404),
        (2, "delivery", 404),
        (2, "live", 200),
        (1, "delivery", 200),
    ] {
        let (status, body) = post(
            &s.router,
            connection,
            "/v1/sandbox/attest",
            session_request([0x26; 32], &LEASE, purpose),
        )
        .await;
        assert_eq!(
            status,
            expected,
            "{purpose} on {connection}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    // A live opening is never the retained original: only the delivery exchange is.
    let s = setup();
    let assigned = assign(&s).await;
    let (_, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x27; 32], &LEASE, "live"),
    )
    .await;
    let d = commit(&s, &assigned, opening([0x27; 32], &body), 1_000 + 3_600);
    live(&s, 5, [0x31; 32]).await;
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
}

/// GOSH Sandbox §5 and Security Protocol S8.2 at the daughter: for inference = true the assigned
/// daughter generates the dedicated seed and its capsule to the customer's recovery key; the
/// Session commits the buyer key, the capsule digest and the policy hash; the prepare purpose
/// attests that preparation alone; the final delivery Session needs the proved Init of the
/// canonical K1 wallet of that key and the original evidence names it; the capsule is released
/// only with the token after the verified delivery and the Access signature.
#[tokio::test]
async fn inference_prepares_the_wallet_key_and_releases_the_capsule_only_after_the_delivery() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let challenge = [0x28; 32];
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request(challenge, &LEASE, "prepare"),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let prepared: AttestationOpening<Session> = opening(challenge, &body);
    let inference = prepared.record.inference.unwrap();
    assert_eq!(inference.inference_policy_sha256, policy().sha256());
    assert_eq!(
        prepared.evidence,
        sbc3::report_data(sbc3::STAGE_SESSION, &challenge, &prepared.record.sha256())
    );
    // Prepare only on the assigning connection.
    let (status, _) = post(
        &s.router,
        2,
        "/v1/sandbox/attest",
        session_request(challenge, &LEASE, "prepare"),
    )
    .await;
    assert_eq!(status, 404);
    // No final Session before the proved wallet Init.
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x29; 32], &LEASE, "delivery"),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    assert_eq!(
        s.chain.0.lock().unwrap().buyer_asked,
        Some(inference.buyer_wallet_pubkey)
    );
    let init = Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    };
    s.chain.0.lock().unwrap().buyer_init = Some(init);
    assert!(s.chain.0.lock().unwrap().buyers_started.is_empty());
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    // The final Session has the same commitments as the prepared one.
    assert_eq!(d.delivery.manifest, prepared.record);
    // GOSH Sandbox §5: no test buyer, native spend or private dispatch before the committed
    // W4 Delivery opens a session.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(s.chain.0.lock().unwrap().buyers_started.is_empty());
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x2b; 32], &LEASE, "delivery"),
    )
    .await;
    assert_eq!(status, 200);
    tokio::task::yield_now().await;
    assert!(s.chain.0.lock().unwrap().buyers_started.is_empty());
    // After the Init the preparation is over.
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x2a; 32], &LEASE, "prepare"),
    )
    .await;
    assert_eq!(status, 404);
    let v = open(&s, &d, 5, [0x31; 32]).await;
    assert!(
        v.get("recovery_capsule").is_none(),
        "no capsule without Access"
    );
    // GOSH Sandbox §5: the test buyer starts once, over the initialized wallet, under the policy,
    // after the committed Delivery, with its gate open.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        s.chain.0.lock().unwrap().buyers_started,
        vec![(inference.buyer_wallet_pubkey, policy().sha256())]
    );
    let gate = s.chain.0.lock().unwrap().buyer_gate.clone().unwrap();
    assert!(gate.is_open());
    open(&s, &d, 6, [0x32; 32]).await;
    tokio::task::yield_now().await;
    assert_eq!(s.chain.0.lock().unwrap().buyers_started.len(), 1);
    let (status, body) = read(&s, &d, 5, "delivery", 0).await;
    assert_eq!(status, 200);
    let evidence = DeliveryEvidence::from_canonical(&body).unwrap();
    assert_eq!(evidence.buyer_wallet_init, Some(init));
    assert_eq!(evidence.sha256(), d.delivery.evidence_sha256);
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let (status, body) = post(
        &s.router,
        5,
        "/v1/sandbox/session",
        access_submit(&scope, &access, &key(3)),
    )
    .await;
    assert_eq!(status, 401, "no capsule for a wrong Access key");
    assert!(!String::from_utf8_lossy(&body).contains("recovery_capsule"));
    let (status, body) = post(
        &s.router,
        5,
        "/v1/sandbox/session",
        access_submit(&scope, &access, &key(2)),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let (_, capsule) = session::token(&body, true).unwrap();
    let capsule = capsule.unwrap();
    assert_eq!(sha256(&capsule), inference.recovery_capsule_sha256);
    let seed = sandbox_client::capsule::open(&RECOVERY_SECRET, &NETWORK, &LEASE, &capsule).unwrap();
    assert_eq!(
        SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
        inference.buyer_wallet_pubkey
    );
    // GOSH Sandbox §5: a terminal stop closes the gate of every native spend and dispatch.
    s.lease.closed().await;
    assert!(!gate.is_open());
}

/// Security Protocol S8.2: the daughter signs and sends the external Init of its own inference
/// wallet, with the key its Session names; it repeats only a refused send, never an accepted or
/// unknown one, and sends nothing before the assignment.
#[tokio::test]
async fn the_daughter_inits_its_inference_wallet_once() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    s.lease.init_buyer_wallet().await;
    assert!(s.chain.0.lock().unwrap().wallet_inits.is_empty());
    let _assigned = assign(&s).await;
    let challenge = [0x28; 32];
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request(challenge, &LEASE, "prepare"),
    )
    .await;
    assert_eq!(status, 200);
    let prepared: AttestationOpening<Session> = opening(challenge, &body);
    let buyer = prepared.record.inference.unwrap().buyer_wallet_pubkey;
    s.chain.0.lock().unwrap().wallet_init_outcomes = vec![Outcome::Refused, Outcome::Unknown];
    for _ in 0..4 {
        s.lease.init_buyer_wallet().await;
    }
    assert_eq!(s.chain.0.lock().unwrap().wallet_inits, [buyer, buyer]);
}

/// Security Protocol S6: the stop destroys the dedicated inference-wallet seed: afterwards no
/// wallet Init is sent and no preparation is attested.
#[tokio::test]
async fn nothing_of_the_inference_wallet_seed_remains_after_the_stop() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let _assigned = assign(&s).await;
    s.lease.closed().await;
    s.lease.init_buyer_wallet().await;
    assert!(s.chain.0.lock().unwrap().wallet_inits.is_empty());
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x28; 32], &LEASE, "prepare"),
    )
    .await;
    assert_eq!(status, 404);
}

/// Extensions X12.2: the pending delivery evidence handoff is accepted only on the assigning
/// connection, for this daughter's own original openings and a certificate of the Assignment's
/// parent key over that Delivery, with the Session view of the Decision's block; the identical
/// upload returns the same acknowledgement, and the session opens only on an acknowledged one.
#[tokio::test]
async fn the_original_evidence_handoff_is_checked_and_retained() {
    let s = setup();
    let assigned = assign(&s).await;
    let challenge = [0x25; 32];
    let (_, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request(challenge, &LEASE, "delivery"),
    )
    .await;
    let session = opening::<Session>(challenge, &body);
    let d = commit(&s, &assigned, session.clone(), 1_000 + 3_600);
    // Not acknowledged yet: no session.
    live(&s, 5, [0x31; 32]).await;
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
    // Another connection than the assigning one.
    let (status, _) = post(&s.router, 2, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!(status, 404);
    // A Session view of another block than the Decision's.
    let v: Value = serde_json::from_slice(&d.handoff).unwrap();
    let mut evidence =
        DeliveryEvidence::from_canonical(&serde_json::to_vec(&v["evidence"]).unwrap()).unwrap();
    let decision = Decision::from_canonical(&serde_json::to_vec(&v["decision"]).unwrap()).unwrap();
    let certificate = unhex(v["certificate"].as_str().unwrap());
    evidence.session_view.decision_block = [0x2c; 32];
    let mut delivery = d.delivery.clone();
    delivery.evidence_sha256 = evidence.sha256();
    let body = handoff_body(&certificate, &decision, &delivery, &evidence);
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
    assert_eq!(status, 400);
    // A certificate of another key.
    let mut forged = certificate.clone();
    forged[150] ^= 1;
    let body = handoff_body(&forged, &decision, &d.delivery, &evidence_of(&d));
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
    assert_eq!(status, 401);
    let (status, ack) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!(status, 200);
    let expected = format!(
        "{{\"delivery_sha256\":\"{}\",\"evidence_sha256\":\"{}\"}}",
        hex(&d.delivery.sha256()),
        hex(&d.delivery.evidence_sha256)
    );
    assert_eq!(ack, expected.as_bytes());
    let (status, again) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!((status, &again), (200, &ack));
    let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 200);
    // The acknowledged evidence with another delivery, decision or certificate is checked too,
    // and the identical upload keeps its answer.
    let mut delivery = d.delivery.clone();
    delivery.evidence_sha256 = [0x2c; 32];
    let mut other = decision;
    other.block_id = [0x2c; 32];
    for (certificate, decision, delivery, expected) in [
        (&certificate, &decision, &delivery, 400),
        (&certificate, &other, &d.delivery, 400),
        (&forged, &decision, &d.delivery, 401),
    ] {
        let body = handoff_body(certificate, decision, delivery, &evidence_of(&d));
        let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
        assert_eq!(status, expected);
    }
    let (status, again) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!((status, again), (200, ack));
}

/// Extensions X12.2: the parent can hand over the evidence of a second Session exchange, after an
/// acknowledgement that it lost; the committed Delivery names either of them.
#[tokio::test]
async fn the_committed_delivery_names_any_acknowledged_evidence_handoff() {
    for named in [0, 1] {
        let s = setup();
        let assigned = assign(&s).await;
        let mut handed = Vec::new();
        for challenge in [[0x25; 32], [0x26; 32]] {
            let request = session_request(challenge, &LEASE, "delivery");
            let (_, body) = post(&s.router, 1, "/v1/sandbox/attest", request).await;
            let session = opening::<Session>(challenge, &body);
            let d = commit(&s, &assigned, session.clone(), 1_000 + 3_600);
            let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff).await;
            assert_eq!(status, 200);
            handed.push(session);
        }
        let d = commit(&s, &assigned, handed.swap_remove(named), 1_000 + 3_600);
        live(&s, 5, [0x31; 32]).await;
        let (status, _) = post(&s.router, 5, "/v1/sandbox/session", scope_body(&d.delivery)).await;
        assert_eq!(status, 200, "{named}");
    }
}

/// The evidence of a test handoff.
fn evidence_of(d: &Delivered) -> DeliveryEvidence {
    let v: Value = serde_json::from_slice(&d.handoff).unwrap();
    DeliveryEvidence::from_canonical(&serde_json::to_vec(&v["evidence"]).unwrap()).unwrap()
}

/// Extensions X7.1: the measured buyer signs a CoveredOrder of this network, lease, Terms,
/// committed Delivery, canonical inference wallet and `market.order` with the original Session
/// accounting key, only for a covered inference order with an open current session; the body is
/// the exact `sandbox.authorize_order{delivery,order,signature}`.
#[tokio::test]
async fn the_covered_order_is_signed_with_the_accounting_key() {
    INFERENCE.with(|i| i.set(true));
    COVERED.with(|c| c.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x28; 32], &LEASE, "prepare"),
    )
    .await;
    assert_eq!(status, 200);
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let order = CoveredOrder {
        network: NETWORK,
        lease: LEASE,
        terms_sha256: terms().sha256(),
        delivery_sha256: d.delivery.sha256(),
        buyer_wallet: BUYER_WALLET,
        nonce: 7,
        book: [0xb0; 64],
        method: tee_market_api::method::MARKET_ORDER,
        value: vec![1, 2, 3],
        fuel_fee_shells: 9,
        body_sha256: [0xb2; 32],
        authorization_id: [0xb3; 32],
    };
    // No session opened yet.
    assert!(s.lease.authorize_order(order.clone()).is_none());
    open(&s, &d, 5, [0x31; 32]).await;
    let body = s.lease.authorize_order(order.clone()).unwrap();
    let a = AuthorizeOrder::from_canonical(&body).unwrap();
    assert_eq!(a.delivery, d.delivery);
    assert_eq!(a.order, order);
    assert!(sandbox_records::crypto::verify_strict(
        &d.delivery.manifest.accounting_pubkey,
        &order.sha256(),
        &a.signature
    ));
    type Edit = fn(&mut CoveredOrder);
    let edits: [Edit; 6] = [
        |o| o.network[0] ^= 1,
        |o| o.lease[0] ^= 1,
        |o| o.terms_sha256[0] ^= 1,
        |o| o.delivery_sha256[0] ^= 1,
        |o| o.buyer_wallet[0] ^= 1,
        |o| o.method ^= 1,
    ];
    for edit in edits {
        let mut other = order.clone();
        edit(&mut other);
        assert!(s.lease.authorize_order(other).is_none());
    }
    // A stopped lease authorizes nothing.
    s.lease.closed().await;
    assert!(s.lease.authorize_order(order).is_none());
}

/// Extensions X7.1: an inference order whose Terms are not covered has no referral authorization.
#[tokio::test]
async fn an_uncovered_order_is_never_authorized() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x28; 32], &LEASE, "prepare"),
    )
    .await;
    s.chain.0.lock().unwrap().buyer_init = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 3,
    });
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    open(&s, &d, 5, [0x31; 32]).await;
    let order = CoveredOrder {
        network: NETWORK,
        lease: LEASE,
        terms_sha256: terms().sha256(),
        delivery_sha256: d.delivery.sha256(),
        buyer_wallet: BUYER_WALLET,
        nonce: 7,
        book: [0xb0; 64],
        method: tee_market_api::method::MARKET_ORDER,
        value: vec![1],
        fuel_fee_shells: 9,
        body_sha256: [0xb2; 32],
        authorization_id: [0xb3; 32],
    };
    assert!(s.lease.authorize_order(order).is_none());
}

/// A key source whose new key `spki` is served from connection 9 on; counts its keys.
fn key_source(lease: &Lease, spki: [u8; 32]) -> Arc<AtomicUsize> {
    let keys = Arc::new(AtomicUsize::new(0));
    let counted = keys.clone();
    lease.set_key_source(Box::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        let switch: Box<dyn FnOnce() -> Result<ConnectionId, String> + Send> =
            Box::new(|| Ok(ConnectionId(9)));
        Ok((spki, switch))
    }));
    keys
}

/// Interfaces §4.4: the RekeyStart challenge request `{previous_binding_sha256,scope}`.
async fn start_challenge(
    s: &Setup,
    d: &Delivered,
    connection: u64,
    previous: [u8; 32],
) -> (u16, Option<[u8; 32]>) {
    let scope = Scope {
        lease: LEASE,
        delivery_sha256: d.delivery.sha256(),
    };
    let mut body = format!(
        "{{\"previous_binding_sha256\":\"{}\",\"scope\":",
        hex(&previous)
    )
    .into_bytes();
    body.extend_from_slice(&scope.to_canonical());
    body.push(b'}');
    let (status, reply) = post(&s.router, connection, "/v1/sandbox/assign", body).await;
    let challenge = (status == 200).then(|| {
        let v: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 1);
        unhex(v["challenge"].as_str().unwrap()).try_into().unwrap()
    });
    (status, challenge)
}

/// Interfaces §4.4: `{parent_signature,rekey_start}` with `signature`, and `extra` canonical
/// members appended.
fn start_body(start: &RekeyStart, signature: [u8; 64], extra: &str) -> Vec<u8> {
    let mut o = format!(
        "{{\"parent_signature\":\"{}\",\"rekey_start\":",
        hex(&signature)
    )
    .into_bytes();
    o.extend_from_slice(&start.to_canonical());
    o.extend_from_slice(extra.as_bytes());
    o.push(b'}');
    o
}

/// Interfaces §4.4, Security Protocol S5: the original parent's RekeyStart of the current
/// binding, with this connection's one-use challenge and signed by the original committed W4
/// key, suspends private work at once and starts the X12 exchange under a new key generated
/// inside the daughter at its current endpoint. A replayed, foreign, unsigned or wrong-key
/// start, and one that selects a key, changes nothing; a repeat starts no second successor.
#[tokio::test]
async fn a_signed_rekey_start_retires_the_current_key_once() {
    let s = setup();
    let keys = key_source(&s.lease, [0x15; 32]);
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    let previous = d.delivery.sha256();
    // Only for the current binding.
    assert_eq!(start_challenge(&s, &d, 5, [7; 32]).await.0, 400);
    let start_of = |challenge| RekeyStart {
        network: NETWORK,
        lease: LEASE,
        previous_binding_sha256: previous,
        challenge,
    };
    let sign = |start: &RekeyStart, signer: &SigningKey| signer.sign(&start.sha256()).to_bytes();
    type Edit = fn(RekeyStart) -> (RekeyStart, Option<[u8; 64]>, &'static str, u16);
    let refusals: [Edit; 7] = [
        // Unsigned.
        |st| (st, Some([0; 64]), "", 401),
        // Not the original parent's key.
        |st| (st, Some(key(6).sign(&st.sha256()).to_bytes()), "", 401),
        // Another order or network.
        |st| {
            (
                RekeyStart {
                    lease: [0x57; 64],
                    ..st
                },
                None,
                "",
                400,
            )
        },
        |st| {
            (
                RekeyStart {
                    network: [0x53; 32],
                    ..st
                },
                None,
                "",
                400,
            )
        },
        // Another predecessor.
        |st| {
            (
                RekeyStart {
                    previous_binding_sha256: [7; 32],
                    ..st
                },
                None,
                "",
                400,
            )
        },
        // Not the outstanding challenge.
        |st| {
            (
                RekeyStart {
                    challenge: [0x54; 32],
                    ..st
                },
                None,
                "",
                400,
            )
        },
        // A caller-selected key.
        |st| {
            (st, None, ",\"tls_spki_sha256\":\"1616161616161616161616161616161616161616161616161616161616161616\"", 400)
        },
    ];
    for (n, edit) in refusals.iter().enumerate() {
        let (status, challenge) = start_challenge(&s, &d, 5, previous).await;
        assert_eq!(status, 200);
        let (st, signature, extra, expected) = edit(start_of(challenge.unwrap()));
        let signature = signature.unwrap_or_else(|| sign(&st, &key(5)));
        let (status, _) = post(
            &s.router,
            5,
            "/v1/sandbox/assign",
            start_body(&st, signature, extra),
        )
        .await;
        assert_eq!(status, expected, "refusal {n}");
        assert!(
            s.lease.admit(ConnectionId(5), &token).is_some(),
            "refusal {n}"
        );
    }
    // A challenge is scoped to its connection.
    let (_, challenge) = start_challenge(&s, &d, 5, previous).await;
    let good = start_of(challenge.unwrap());
    let body = start_body(&good, sign(&good, &key(5)), "");
    assert_eq!(
        post(&s.router, 6, "/v1/sandbox/assign", body.clone())
            .await
            .0,
        400
    );
    // A fresh challenge replaces the outstanding one.
    let (_, challenge) = start_challenge(&s, &d, 5, previous).await;
    let good = start_of(challenge.unwrap());
    let body = start_body(&good, sign(&good, &key(5)), "");
    let (status, reply) = post(&s.router, 5, "/v1/sandbox/assign", body.clone()).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&reply));
    assert_eq!(reply, b"{}");
    assert!(s.lease.admit(ConnectionId(5), &token).is_none());
    assert_eq!(keys.load(Ordering::SeqCst), 1);
    // The candidate Session differs only in the new key and its Boot, at the current endpoint.
    let (b, sess) = candidate(&s, 9, ([0x71; 32], [0x72; 32])).await;
    assert_eq!(b.record.tls_spki_sha256, [0x15; 32]);
    assert_eq!(b.record.endpoint, boot().endpoint);
    let session = Session {
        boot_sha256: b.record.sha256(),
        tls_spki_sha256: [0x15; 32],
        ..d.delivery.manifest.clone()
    };
    assert_eq!(sess.record, session);
    // A replay, or a new challenge, starts no second successor.
    assert_ne!(post(&s.router, 5, "/v1/sandbox/assign", body).await.0, 200);
    assert_eq!(start_challenge(&s, &d, 9, previous).await.0, 503);
    assert_eq!(keys.load(Ordering::SeqCst), 1);
    // The existing X12 authorization completes the exchange.
    let good = authorization(&d, previous, 1, &b, &sess);
    let (status, _) = post(
        &s.router,
        9,
        "/v1/sandbox/assign",
        rekey_body(&good, &key(5)),
    )
    .await;
    assert_eq!(status, 200);
}

/// Security Protocol S5: the daughter's own observed key loss suspends private work at once,
/// without any parent request, and starts the successor exchange; without a new key the lost
/// continuity is terminal.
#[tokio::test]
async fn a_local_key_loss_suspends_at_once() {
    let s = setup();
    let keys = key_source(&s.lease, [0x15; 32]);
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    s.lease.retire_key().await.unwrap();
    assert!(s.lease.admit(ConnectionId(5), &token).is_none());
    assert_eq!(keys.load(Ordering::SeqCst), 1);
    candidate(&s, 9, ([0x71; 32], [0x72; 32])).await;
    // Without a key source the lease stops.
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    assert!(s.lease.retire_key().await.is_err());
    assert!(s.lease.admit(ConnectionId(5), &token).is_none());
    let (status, _) = post(&s.router, 6, "/v1/sandbox/session", scope_body(&d.delivery)).await;
    assert_eq!(status, 503);
}

/// Interfaces §4.4: a same-key renewal is no rekey: it suspends nothing.
#[tokio::test]
async fn a_same_key_renewal_is_no_rekey() {
    let s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let token = token_of(&s, &v, &d, 5).await;
    assert!(s
        .lease
        .begin_rekey(boot().tls_spki_sha256, boot().endpoint, from(6))
        .is_err());
    assert!(s.lease.admit(ConnectionId(5), &token).is_some());
    let (status, _) = post(
        &s.router,
        6,
        "/v1/sandbox/attest",
        session_request([0x70; 32], &LEASE, "rekey"),
    )
    .await;
    assert_eq!(status, 404);
}

/// Interfaces §5 "Native inference test path": the private inference socket serves only C0
/// `POST /v1/chat/completions`, and only for a lease whose test buyer runs; no sandbox, envd or
/// other operation is reachable on it.
#[tokio::test]
async fn the_inference_socket_serves_only_c0_of_a_running_test_buyer() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let c0 = sandbox_supervisor::test_buyer::router(s.lease.clone());
    let body = br#"{"model":"m","messages":[]}"#.to_vec();
    let (status, answer) = post(&c0, 1, "/v1/chat/completions", body.clone()).await;
    assert_eq!((status, code(&answer).as_str()), (404, "not_found"));
    for path in [
        "/v1/sandbox/attest",
        "/v1/sandbox/session",
        "/files",
        "/process.Process/Start",
        "/v1/sandbox/sign",
    ] {
        let (status, answer) = post(&c0, 1, path, body.clone()).await;
        assert_eq!(
            (status, code(&answer).as_str()),
            (404, "not_found"),
            "{path}"
        );
    }
}

/// GOSH Sandbox §5, Security Protocol S6: a terminal stop that races the real test buyer's start
/// leaves no buyer: its key copy is wiped, its gate is closed and nothing is sent or dispatched
/// after the stop.
#[tokio::test]
async fn a_stop_racing_the_real_test_buyers_start_leaves_no_authority() {
    INFERENCE.with(|i| i.set(true));
    let s = setup();
    let assigned = assign(&s).await;
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request([0x28; 32], &LEASE, "prepare"),
    )
    .await;
    assert_eq!(status, 200);
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    {
        let mut facts = s.chain.0.lock().unwrap();
        facts.buyer_init = Some(Checkpoint {
            block_id: [0xb1; 32],
            transaction_id: [0xc1; 32],
            event_index: 3,
        });
        facts.real_start = Some(release.clone());
    }
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    open(&s, &d, 5, [0x31; 32]).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let gate = s.chain.0.lock().unwrap().buyer_gate.clone().unwrap();
    assert!(gate.is_open());
    // The stop comes while the start still runs.
    s.lease.closed().await;
    release.notify_one();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!gate.is_open());
    assert!(s.lease.test_buyer().is_none());
    let (native, wallet, _disk) = s.chain.0.lock().unwrap().real.take().unwrap();
    assert!(native.closed.load(std::sync::atomic::Ordering::SeqCst));
    tee_buyer::Wallet::send(&*wallet, [9; 64], "market.order", Vec::new(), 1).await;
    assert!(native.sent.lock().unwrap().is_empty());
}

/// A daughter on the module route (GOSH Sandbox §3).
fn module_boot() -> Boot {
    Boot {
        placement: Placement::Module {
            hosting_profile_sha256: [0x9d; 32],
            module_operator: [0x31; 32],
            order: 7,
            ordering_wallet: [0x39; 64],
            provider: 3,
        },
        key: BootKey::MachineIdSha256([0x32; 32]),
        ..boot()
    }
}

/// The proved module delivery of `module_boot` with the ordering key(4).
fn module_lineage() -> Lineage {
    let at = |i: u32| Checkpoint {
        block_id: [0xa1; 32],
        transaction_id: [0xa2; 32],
        event_index: i,
    };
    Lineage {
        certification: at(1),
        recording: at(2),
        machine: at(3),
        ordering_pubkey: key(4).verifying_key().to_bytes(),
        answer_sha256: [0xa3; 32],
        machine_id_sha256: [0x32; 32],
        boot_sha256: module_boot().sha256(),
        endpoint: module_boot().endpoint,
        hw_identity: [0xa4; 32],
        current_hw_identity: [0xa4; 32],
        current_nitro_epoch: 0,
        current_answer: at(3),
        original_nitro_epoch: 0,
        original_nitro_lt: 0,
        daughter_release: [0; 32],
        module_generation: 0,
        deployed_at: 0,
        ordered_at: 0,
    }
}

/// GOSH Sandbox §3, Interfaces §§4.2-4.3, Security Protocol S4: on the module route the
/// Assignment is co-signed by the original ordering-wallet key of the proved module delivery of
/// this daughter's own machine and Boot, and the delivery evidence names exactly its K3, R7 and
/// V12 checkpoints; without that delivery the route stays `503 not_ready`.
#[tokio::test]
async fn a_module_daughter_is_assigned_and_delivered_under_its_proved_lineage() {
    let module = module_boot();
    let s = setup_with(module.clone(), profile());
    let boot_challenge = [0x22; 32];
    let (_, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        boot_request(boot_challenge),
    )
    .await;
    let boot_opening = opening(boot_challenge, &body);
    let (_, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let a = Assignment {
        allocation: module.placement.sha256(),
        boot_sha256: module.sha256(),
        ..assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap())
    };
    // A lineage of another machine or another Boot is no authority.
    for other in [
        Lineage {
            machine_id_sha256: [0x33; 32],
            ..module_lineage()
        },
        Lineage {
            boot_sha256: boot().sha256(),
            ..module_lineage()
        },
    ] {
        s.chain.0.lock().unwrap().module = Some(other);
        let body = submit(&a, &key(5), &key(4));
        let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", body).await;
        assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    }
    s.chain.0.lock().unwrap().module = Some(module_lineage());
    // Co-signed by another key than the ordering key.
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&a, &key(5), &key(6)),
    )
    .await;
    assert_eq!((status, code(&body).as_str()), (401, "bad_signature"));
    let (status, body) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&a, &key(5), &key(4)),
    )
    .await;
    assert_eq!((status, &body[..]), (200, &b"{}"[..]));
    let assigned = Assigned {
        boot: boot_opening,
        parent_signature: key(5).sign(&a.sha256()).to_bytes(),
        assignment_signature: key(4).sign(&a.sha256()).to_bytes(),
        assignment: a,
    };
    let challenge = [0x25; 32];
    let (_, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        session_request(challenge, &LEASE, "delivery"),
    )
    .await;
    let session = opening::<Session>(challenge, &body);
    // Evidence without the module checkpoints is refused.
    let lineage = s.chain.0.lock().unwrap().module.take();
    let bare = commit(&s, &assigned, session.clone(), 1_000 + 3_600);
    s.chain.0.lock().unwrap().module = lineage;
    let (status, _) = post(&s.router, 1, "/v1/sandbox/assign", bare.handoff).await;
    assert_eq!(status, 400);
    let d = commit(&s, &assigned, session, 1_000 + 3_600);
    assert_eq!(
        evidence_of(&d).module,
        Some(ModuleEvidence {
            certification: module_lineage().certification,
            recording: module_lineage().recording,
            machine: module_lineage().machine,
        })
    );
    // While the delivery is not proved, no acknowledgement.
    s.chain.0.lock().unwrap().module = None;
    let (status, body) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
    s.chain.0.lock().unwrap().module = Some(module_lineage());
    let (status, ack) = post(&s.router, 1, "/v1/sandbox/assign", d.handoff.clone()).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&ack));
}

/// Extensions X12: on the module route the daughter starts a successor exchange and accepts the
/// parent's authorization only with the module operator's proved recheck of the original order
/// for exactly the candidate Boot.
#[tokio::test]
async fn a_module_rekey_needs_the_proved_recheck_of_the_candidate_boot() {
    let module = module_boot();
    let s = setup_with(module.clone(), profile());
    s.chain.0.lock().unwrap().module = Some(module_lineage());
    let boot_challenge = [0x22; 32];
    let (_, body) = post(
        &s.router,
        1,
        "/v1/sandbox/attest",
        boot_request(boot_challenge),
    )
    .await;
    let boot_opening = opening(boot_challenge, &body);
    let (_, body) = post(&s.router, 1, "/v1/sandbox/assign", assign_scope()).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let a = Assignment {
        allocation: module.placement.sha256(),
        boot_sha256: module.sha256(),
        ..assignment(unhex(v["challenge"].as_str().unwrap()).try_into().unwrap())
    };
    let (status, _) = post(
        &s.router,
        1,
        "/v1/sandbox/assign",
        submit(&a, &key(5), &key(4)),
    )
    .await;
    assert_eq!(status, 200);
    let assigned = Assigned {
        boot: boot_opening,
        parent_signature: key(5).sign(&a.sha256()).to_bytes(),
        assignment_signature: key(4).sign(&a.sha256()).to_bytes(),
        assignment: a,
    };
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    open(&s, &d, 5, [0x31; 32]).await;
    let new_endpoint = Origin::parse("https://198.51.100.9:8700").unwrap();
    s.lease
        .begin_rekey([0x14; 32], new_endpoint, from(6))
        .unwrap();
    let (b, sess) = candidate(&s, 8, ([0x71; 32], [0x72; 32])).await;
    let at = Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xb2; 32],
        event_index: 4,
    };
    let with = |recheck| RekeyAuthorization {
        recheck,
        ..authorization(&d, d.delivery.sha256(), 1, &b, &sess)
    };
    // No recheck, or one that is not proved for the candidate Boot.
    for (recheck, proved) in [
        (None, None),
        (Some(at), None),
        (Some(at), Some((at, boot().sha256()))),
        (
            Some(at),
            Some((
                Checkpoint {
                    event_index: 5,
                    ..at
                },
                b.record.sha256(),
            )),
        ),
    ] {
        s.chain.0.lock().unwrap().recheck = proved;
        let (status, _) = post(
            &s.router,
            8,
            "/v1/sandbox/assign",
            rekey_body(&with(recheck), &key(5)),
        )
        .await;
        assert_eq!(status, 400);
    }
    s.chain.0.lock().unwrap().recheck = Some((at, b.record.sha256()));
    let (status, reply) = post(
        &s.router,
        8,
        "/v1/sandbox/assign",
        rekey_body(&with(Some(at)), &key(5)),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&reply));
}

/// The event names that a [`PolicyEvents`] read from its verifier, `None` for every name, and
/// its switch that makes those reads fail.
#[derive(Clone, Default)]
struct Probe {
    reads: Arc<Mutex<Vec<Option<String>>>>,
    failing: Arc<AtomicBool>,
    omit_selections: Arc<AtomicBool>,
}

/// Proved events by account, of every name or the one named, and the newest block time. It
/// records each read of `verifier`; while the probe's `failing` is set, those reads fail.
struct PolicyEvents {
    accounts: Vec<(A64, Vec<events::Proved>)>,
    verifier: A64,
    probe: Probe,
}

#[async_trait]
impl Events for PolicyEvents {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        if *account == self.verifier {
            self.probe
                .reads
                .lock()
                .unwrap()
                .push(name.map(str::to_owned));
            if self.probe.failing.load(Ordering::SeqCst) {
                return Err("no reading".into());
            }
            if name == Some("tee.code.selected")
                && self.probe.omit_selections.load(Ordering::SeqCst)
            {
                return Ok(Vec::new());
            }
        }
        let all = self.accounts.iter().find(|(a, _)| a == account);
        Ok(all.map_or_else(Vec::new, |(_, proved)| {
            let named = |(e, _): &&events::Proved| name.is_none_or(|n| e.event_name == n);
            proved.iter().filter(named).cloned().collect()
        }))
    }

    async fn newest_block_time(&self) -> Result<u64, String> {
        Ok(1_001)
    }
}

/// The committed order of an assigned and delivered lease of `s` with its proved events, the K3
/// admission of the daughter release with and without a retirement at 1_002, and the SNP verifier.
struct PolicyWorld {
    release: NetworkRelease,
    order: A64,
    k3: A64,
    snp: A64,
    paid_end: u64,
    pending: Vec<events::Proved>,
    active: Vec<events::Proved>,
    admitted: Vec<events::Proved>,
    retired: Vec<events::Proved>,
}

impl PolicyWorld {
    async fn new(s: &Setup) -> Self {
        let release = NetworkRelease {
            network: NETWORK,
            market_package_vector: [2; sbc3::VECTOR_LEN],
            service_package: [3; 32],
            order_package: [4; 32],
            sponsor: [0; 64],
            order_selected_code_id: [5; 32],
            order_code_hash: [6; 32],
            order_descriptor_hash: [7; 32],
        };
        let seller = release
            .seller_wallet(&key(9).verifying_key().to_bytes())
            .unwrap();
        let terms = Terms {
            seller_wallet: seller,
            ..terms()
        };
        let (order, created) = shutdown_order(&release, &terms);
        {
            let mut facts = s.chain.0.lock().unwrap();
            facts.order_address = Some(order);
            facts.seller_wallet = Some(seller);
            facts.pending.as_mut().unwrap().terms = terms.clone();
        }
        let assigned = assign_order(
            s,
            Assignment {
                lease: order,
                seller_wallet: seller,
                terms_sha256: terms.sha256(),
                ..assignment([0; 32])
            },
        )
        .await;
        let paid_end = 1_000 + 3_600;
        let d = deliver(s, &assigned, paid_end).await;
        let daughter = boot().daughter_release;
        let k3 = code_store(&release).unwrap();
        let admitted =
            events::daughter_admitted(&k3, &daughter, &[0x71; 32], "snp", Some([0x72; 32]));
        Self {
            release,
            order,
            k3,
            snp: tee_seller::daughter_chain::verifier(&release, "snp").unwrap(),
            paid_end,
            pending: vec![created.clone()],
            active: vec![
                created,
                shutdown_delivery(&d, paid_end, terms.rent().unwrap()),
            ],
            retired: vec![
                admitted.clone(),
                events::daughter_retiring(&k3, &daughter, 1_002),
            ],
            admitted: vec![admitted],
        }
    }

    /// The daughter's chain over these order and K3 events and the verifier's `selections`, with
    /// the image executable `wasm`.
    fn chain(
        &self,
        order_events: &[events::Proved],
        releases: &[events::Proved],
        selections: &[events::Proved],
        wasm: Option<Vec<u8>>,
    ) -> ProvedChain<PolicyEvents> {
        self.probed(order_events, releases, selections, wasm, Probe::default())
    }

    /// [`Self::chain`] whose verifier reads `probe` records and fails.
    fn probed(
        &self,
        order_events: &[events::Proved],
        releases: &[events::Proved],
        selections: &[events::Proved],
        wasm: Option<Vec<u8>>,
        probe: Probe,
    ) -> ProvedChain<PolicyEvents> {
        let events = PolicyEvents {
            accounts: vec![
                (self.order, order_events.to_vec()),
                (self.k3, releases.to_vec()),
                (self.snp, selections.to_vec()),
            ],
            verifier: self.snp,
            probe,
        };
        ProvedChain::new(self.release, boot().daughter_release, events).with_verifier("snp", wasm)
    }
}

/// GOSH Sandbox S3, M K4 (approved D2): the daughter opens the current selection of its platform
/// verifier with the image's `verifier.wasm`. Without that executable, without a selection or
/// with a later selection of another code, the pending order and the committed delivery are
/// refused, so no new assignment, Session or rekey is admitted; the opened selection admits them.
/// The cutoff C stays the committed paid end or the earlier known K3 retirement: an unopenable
/// selection neither ends the lease before it nor keeps it past it.
#[tokio::test]
async fn an_unopenable_current_selection_refuses_new_operations_and_keeps_the_cutoff() {
    let s = setup();
    let w = PolicyWorld::new(&s).await;
    let (wasm, code_hash) = events::policy_wasm("snp:*:*", 0, false);
    let opened = events::code_selected(&w.snp, &[0x5d; 32], &code_hash);
    let later = events::code_selected(&w.snp, &[0x6d; 32], &[0x6e; 32]);

    let open = Some(wasm.clone());
    let current = std::slice::from_ref(&opened);
    let c = w.chain(&w.pending, &w.retired, current, open.clone());
    assert!(c.pending_order(&w.order).await.is_some());
    let c = w.chain(&w.active, &w.retired, current, open.clone());
    assert_eq!(c.delivery(&w.order).await.unwrap().ends_at, 1_002);
    let c = w.chain(&w.active, &w.admitted, current, open.clone());
    assert_eq!(c.delivery(&w.order).await.unwrap().ends_at, w.paid_end);
    let unopenable = [
        (vec![opened.clone(), later.clone()], open.clone()),
        (vec![opened.clone()], None),
        (Vec::new(), open.clone()),
    ];
    for (selections, wasm) in unopenable {
        let c = w.chain(&w.pending, &w.retired, &selections, wasm.clone());
        assert!(c.pending_order(&w.order).await.is_none());
        let c = w.chain(&w.active, &w.retired, &selections, wasm);
        assert!(c.delivery(&w.order).await.is_none());
    }

    let unopenable = [opened, later];
    let follow = |releases: &[events::Proved]| {
        let (c, lease) = (
            w.chain(&w.active, releases, &unopenable, open.clone()),
            s.lease.clone(),
        );
        tokio::spawn(async move { c.follow(lease, Duration::from_millis(10)).await })
    };
    // No earlier known retirement: the lease keeps its paid end.
    let follower = follow(&w.admitted);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(s.lease.stopping().now_or_never().is_none());
    follower.abort();
    // The known K3 retirement still lowers the cutoff and stops the lease.
    let follower = follow(&w.retired);
    tokio::time::timeout(Duration::from_secs(5), s.lease.stopping())
        .await
        .expect("the known retirement did not stop the lease");
    follower.abort();
}

/// X12, K4: the daughter reads the current selection by name, the verifier's
/// `tee.code.selected` and, only without one, its initial `avm.account.init`, never the whole
/// history of the shared verifier; the decision is the same.
#[tokio::test]
async fn the_current_selection_is_read_by_name_not_from_the_whole_history() {
    let s = setup();
    let w = PolicyWorld::new(&s).await;
    let (wasm, code_hash) = events::policy_wasm("snp:*:*", 0, false);
    let init = events::account_init(&w.snp, &[0x5d; 32], &code_hash);
    let upgraded = events::code_selected(&w.snp, &[0x5e; 32], &code_hash);
    let row = events::policy(&w.snp, "snp:*:*", 900, true);
    let verifier_reads = |probe: &Probe| probe.reads.lock().unwrap().clone();
    let named = |n: &str| Some(n.to_owned());
    // Upgraded: one read of the selections.
    let (history, probe) = ([init.clone(), row.clone(), upgraded], Probe::default());
    let c = w.probed(
        &w.pending,
        &w.retired,
        &history,
        Some(wasm.clone()),
        probe.clone(),
    );
    assert!(c.pending_order(&w.order).await.is_some());
    assert_eq!(verifier_reads(&probe), [named("tee.code.selected")]);
    // A replay of an empty named selection cannot reactivate Init after an upgrade.
    probe.omit_selections.store(true, Ordering::SeqCst);
    probe.reads.lock().unwrap().clear();
    assert!(c.pending_order(&w.order).await.is_none());
    assert_eq!(verifier_reads(&probe), [named("tee.code.selected")]);
    probe.omit_selections.store(false, Ordering::SeqCst);
    assert!(c.pending_order(&w.order).await.is_some());
    // Never upgraded: then the initial selection.
    let (history, probe) = ([init, row], Probe::default());
    let c = w.probed(&w.pending, &w.retired, &history, Some(wasm), probe.clone());
    assert!(c.pending_order(&w.order).await.is_some());
    assert_eq!(
        verifier_reads(&probe),
        [named("tee.code.selected"), named("avm.account.init")]
    );
}

/// GOSH Sandbox S3, M K4 (approved D2), X12: the current selection is the latest
/// `tee.code.selected` read in chain order. A malformed latest row refuses the pending order and
/// the committed delivery; it never falls back to the opened earlier selection or to the opened
/// Init. Selection rows out of native order or repeated refuse too. The opened Init of a verifier
/// never upgraded and an opened well-formed latest selection admit them.
#[tokio::test]
async fn a_malformed_latest_selection_or_an_unordered_read_refuses_new_operations() {
    let s = setup();
    let w = PolicyWorld::new(&s).await;
    let (wasm, code_hash) = events::policy_wasm("snp:*:*", 0, false);
    let init = events::account_init(&w.snp, &[0x5d; 32], &code_hash);
    let opened = events::code_selected(&w.snp, &[0x5e; 32], &code_hash);
    let later = events::code_selected(&w.snp, &[0x5f; 32], &code_hash);
    let mut malformed = later.clone();
    malformed.0.topics.clear();
    let open = Some(wasm);
    let admitting = [vec![init.clone()], vec![init.clone(), opened.clone()]];
    for history in admitting {
        let c = w.chain(&w.pending, &w.admitted, &history, open.clone());
        assert!(c.pending_order(&w.order).await.is_some());
        let c = w.chain(&w.active, &w.admitted, &history, open.clone());
        assert_eq!(c.delivery(&w.order).await.unwrap().ends_at, w.paid_end);
    }
    let refusing = [
        vec![init.clone(), opened.clone(), malformed.clone()],
        vec![init.clone(), malformed],
        vec![init.clone(), later, opened.clone()],
        vec![init, opened.clone(), opened],
    ];
    for history in refusing {
        let c = w.chain(&w.pending, &w.admitted, &history, open.clone());
        assert!(c.pending_order(&w.order).await.is_none());
        let c = w.chain(&w.active, &w.admitted, &history, open.clone());
        assert!(c.delivery(&w.order).await.is_none());
    }
}

/// GOSH Sandbox S3 (approved D2), test specification line 148: after an unopenable current
/// selection, a failed verifier read does not restore authority: new operations stay refused,
/// the lease is not ended by the outage and the cutoff C stays the known K3 retirement.
#[tokio::test]
async fn a_failed_verifier_read_does_not_restore_authority() {
    let s = setup();
    let w = PolicyWorld::new(&s).await;
    let (wasm, code_hash) = events::policy_wasm("snp:*:*", 0, false);
    let unopenable = [
        events::code_selected(&w.snp, &[0x5d; 32], &code_hash),
        events::code_selected(&w.snp, &[0x6d; 32], &[0x6e; 32]),
    ];
    for releases in [&w.admitted, &w.retired] {
        let probe = Probe::default();
        let c = w.probed(
            &w.pending,
            releases,
            &unopenable,
            Some(wasm.clone()),
            probe.clone(),
        );
        assert!(c.pending_order(&w.order).await.is_none());
        probe.failing.store(true, Ordering::SeqCst);
        assert!(c.pending_order(&w.order).await.is_none());
        let probe = Probe::default();
        let c = w.probed(
            &w.active,
            releases,
            &unopenable,
            Some(wasm.clone()),
            probe.clone(),
        );
        assert!(c.delivery(&w.order).await.is_none());
        probe.failing.store(true, Ordering::SeqCst);
        assert!(c.delivery(&w.order).await.is_none());
    }
    let follow = |releases: &[events::Proved]| {
        let probe = Probe::default();
        probe.failing.store(true, Ordering::SeqCst);
        let c = w.probed(&w.active, releases, &unopenable, Some(wasm.clone()), probe);
        let lease = s.lease.clone();
        tokio::spawn(async move { c.follow(lease, Duration::from_millis(10)).await })
    };
    // The outage ends nothing before the paid end.
    let follower = follow(&w.admitted);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(s.lease.stopping().now_or_never().is_none());
    follower.abort();
    // The known K3 retirement still stops the lease.
    let follower = follow(&w.retired);
    tokio::time::timeout(Duration::from_secs(5), s.lease.stopping())
        .await
        .expect("the known retirement did not stop the lease");
    follower.abort();
}

/// GOSH Sandbox S3, M K4 (approved D2): the image's `verifier.wasm` must open to a policy of the
/// daughter's own platform. An executable that is the current selection but opens to a policy
/// scoped to another platform refuses the pending order and the committed delivery; the same
/// selection of an SNP-scoped executable admits them.
#[tokio::test]
async fn a_verifier_opening_for_another_platform_refuses_new_operations() {
    let s = setup();
    let w = PolicyWorld::new(&s).await;
    for (scope, admits) in [("tdx:*:*", false), ("snp:*:*", true)] {
        let (wasm, code_hash) = events::policy_wasm(scope, 0, false);
        let current = [events::code_selected(&w.snp, &[0x5d; 32], &code_hash)];
        let c = w.chain(&w.pending, &w.retired, &current, Some(wasm.clone()));
        assert_eq!(c.pending_order(&w.order).await.is_some(), admits, "{scope}");
        let c = w.chain(&w.active, &w.retired, &current, Some(wasm));
        assert_eq!(c.delivery(&w.order).await.is_some(), admits, "{scope}");
    }
}
