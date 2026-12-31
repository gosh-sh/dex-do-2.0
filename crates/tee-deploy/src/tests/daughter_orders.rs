//! Module daughter orders (market D5; technical sections 22 and 22.6, canon changes C5.4,
//! C5.5, C5.7 and C6.1): the eligibility gate before console work, certification by the Boot
//! proof, TDA2, recheck mode 1 and the signed disposal TDD1. Evidence is synthetic only.

use super::*;
use crate::daughter::{BuyerOrder, Facts, Relay, RelayMode};
use crate::DaughterRelease;
use sandbox_records::{
    canon::{self, Origin},
    sbc3, Boot, BootKey, DaughterOrder, HostingProfile, Placement, Profile, Record, Route,
};
use tee_miner_verifier as verifier;

#[allow(
    dead_code,
    clippy::duplicate_mod,
    reason = "the shared synthetic daughter fixture builds on the synthetic SNP report builder"
)]
#[path = "../../../../tests/sandbox/synthetic_daughter.rs"]
mod synthetic;

#[path = "daughter_rows.rs"]
mod daughter_rows;

#[path = "daughter_refusals.rs"]
mod daughter_refusals;

#[cfg(feature = "test-certificates")]
#[path = "closed_orders.rs"]
mod closed_orders;

const DAUGHTER_IMAGE: &[u8] = b"MZ\0test-only synthetic daughter UKI";
const TENANT: [u8; 32] = [0x7e; 32];
const GENERATION: u64 = 2;
const MODULE_RELEASE: [u8; 32] = [0x71; 32];
const NETWORK: [u8; 32] = [0x4e; 32];
/// A delivered buyer order before its paid end.
const ACTIVE: BuyerOrder = BuyerOrder::Active { ends_at: u64::MAX };

fn daughter_release() -> [u8; 32] {
    Sha256::digest(DAUGHTER_IMAGE).into()
}

fn direct_route() -> Route {
    Route::DirectVlek {
        csp_id: b"csp".to_vec(),
        vlek_miner_release: [0x62; 32],
    }
}

fn hosting_profile(provider: &str, route: Route) -> HostingProfile {
    HostingProfile {
        provider_id: provider.into(),
        route,
        platform: "snp".into(),
        launch: "uki".into(),
        adapter_release_id: Sha256::digest(b"console double").into(),
        artifact_release_ids: vec![daughter_release()],
        api_manifest_sha256: [0x61; 32],
    }
}

/// Extensions X3: the status advertises exactly the packaged daughter releases that the active
/// session's provider and proved tenant can host, and nothing without that session.
#[tokio::test]
async fn status_lists_the_daughters_of_the_activated_tenant_only() {
    let module = daughter_module(Default::default(), target(1), Some(TENANT));
    let provider = || module.status()["providers"]["dummy"].clone();
    let profile = hosting_profile("dummy", Route::Module).sha256();
    assert_eq!(
        provider()["daughters"],
        json!([{"release_id":hex::encode(daughter_release()),
            "hosting_profile_sha256":hex::encode(profile),
            "tenant_sha256":hex::encode(TENANT)}])
    );
    install(&module, TOKEN.as_bytes(), None);
    assert!(provider().get("daughters").is_none());
}

/// Extensions X14: the loader refuses a daughter whose module-route hosting profile for one of its
/// providers commits other adapter bytes than that provider's plugin.
#[tokio::test]
async fn a_bundle_for_another_adapter_is_refused_at_load() {
    let loaded = |profiles| {
        load(
            Default::default(),
            target(1),
            synthetic::measurements(daughter_release()),
            profiles,
        )
    };
    let other = |provider, route| HostingProfile {
        adapter_release_id: [0x60; 32],
        ..hosting_profile(provider, route)
    };
    let exact = || hosting_profile("dummy", Route::Module);
    assert!(loaded(vec![exact()]).is_ok());
    // Extensions X14: the module's own release is not its adapter's.
    let enclosing = HostingProfile {
        adapter_release_id: MODULE_RELEASE,
        ..exact()
    };
    for profiles in [
        vec![other("dummy", Route::Module)],
        vec![exact(), other("dummy-sandbox", Route::Module)],
        vec![enclosing],
    ] {
        let error = loaded(profiles).err().unwrap();
        assert!(error.contains("another console adapter"), "{error}");
    }
    // A provider that this module does not hold and the route without a module bind nothing here.
    assert!(loaded(vec![
        exact(),
        other("other", Route::Module),
        other("dummy", direct_route())
    ])
    .is_ok());
    // Security Protocol S7: "No automatic TDX support from a profile name." The consoles start a
    // UKI on SEV-SNP, so a TDX profile of the same provider and adapter is offered to nobody.
    let tdx = HostingProfile {
        platform: "tdx".into(),
        launch: "dstack".into(),
        ..exact()
    };
    for (profiles, offered) in [(vec![exact(), tdx.clone()], 1), (vec![tdx], 0)] {
        let module = loaded(profiles).unwrap();
        install(&module, TOKEN.as_bytes(), Some(TENANT));
        let status = module.status()["providers"]["dummy"]["daughters"].clone();
        let status = status.as_array().unwrap().clone();
        assert_eq!(status.len(), offered);
        let snp = hex::encode(exact().sha256());
        assert!(status
            .iter()
            .all(|row| row["hosting_profile_sha256"] == snp));
    }
}

fn daughter_event() -> DeployOrder {
    DeployOrder {
        release_id: daughter_release(),
        ..order(1)
    }
}

fn facts() -> Facts {
    let event = daughter_event();
    Facts {
        order: DaughterOrder {
            network: NETWORK,
            order_contract: event.order_contract,
            order: event.order,
            service: [0x51; 64],
            lease: [0x52; 64],
            lease_owner: [0x53; 32],
            lease_nonce: [0x54; 32],
            lease_init_hash: [0x55; 32],
            ordering_wallet: event.wallet,
            provider: 3,
            provider_name: event.provider,
            hosting_profile_sha256: [0x58; 32],
            tenant_sha256: TENANT,
            release_id: event.release_id,
            module_release_id: MODULE_RELEASE,
            module_generation: GENERATION,
            price: 10,
        },
        ordered_at: 0,
        seller_wallet: [0x57; 64],
        serving: Some((MODULE_RELEASE, GENERATION)),
        retired: false,
        admitted: true,
        buyer: BuyerOrder::Pending {
            order: [0x52; 64],
            customer_pubkey: [0x53; 32],
            nonce: [0x54; 32],
            init_hash: [0x55; 32],
            seller_wallet: [0x57; 64],
            seconds: 14_400,
            paid_at: 0,
            rent: 10,
        },
        recorded: None,
        delivery: None,
        delete: None,
        undelivered: vec![],
        deleted: false,
        relay: None,
    }
}

/// The daughter's Boot for `challenge` on the provisioned machine, with its VLEK evidence.
struct DaughterTarget {
    /// The daughter's current TLS key; a rekey replaces it (Extensions X12).
    tls: Mutex<SyntheticSnp>,
    /// The hosting profile the Boot names, the one of the paid order.
    hosting_profile: Mutex<[u8; 32]>,
    /// The order the Boot names; another order makes it a foreign allocation.
    order: std::sync::atomic::AtomicU64,
    challenges: Mutex<Vec<[u8; 32]>>,
    /// The port at which the module last asked it, the one of its launch data.
    port: std::sync::atomic::AtomicU16,
    /// The first tries get no answer.
    unanswered: std::sync::atomic::AtomicUsize,
    /// The first boots answer from a host the trust policy does not admit.
    wrong_hosts: std::sync::atomic::AtomicUsize,
    /// Runs at the next boot, while the attempt certifies.
    pause_boot: AtomicBool,
    on_boot: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl DaughterTarget {
    fn boot(&self) -> Boot {
        Boot {
            network: NETWORK,
            placement: Placement::Module {
                hosting_profile_sha256: *self.hosting_profile.lock().unwrap(),
                module_operator: OPERATOR,
                order: self.order.load(Ordering::Relaxed),
                ordering_wallet: [0x39; 64],
                provider: 3,
            },
            daughter_release: daughter_release(),
            profile: Profile {
                vcpu: 1,
                ram_mib: 1024,
                disk_mib: 1024,
            },
            tls_spki_sha256: self.tls.lock().unwrap().spki_hash,
            endpoint: Origin(
                MACHINE_ADDRESS.parse().unwrap(),
                self.port.load(Ordering::Relaxed),
            ),
            nonce: [0x3e; 32],
            key: BootKey::MachineIdSha256(Sha256::digest(b"123").into()),
        }
    }
}

#[async_trait]
impl MinerTransport for DaughterTarget {
    async fn attest(&self, _: SocketAddr, _: [u8; 32]) -> Result<MinerAttestation, String> {
        Err("not a miner".into())
    }
    async fn daughter_boot(
        &self,
        address: SocketAddr,
        challenge: [u8; 32],
        _: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        assert_eq!(address.ip().to_string(), MACHINE_ADDRESS);
        self.port.store(address.port(), Ordering::Relaxed);
        self.challenges.lock().unwrap().push(challenge);
        if self
            .unanswered
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err("daughter did not answer".into());
        }
        if self.pause_boot.swap(false, Ordering::Relaxed) {
            return std::future::pending().await;
        }
        if let Some(hook) = self.on_boot.lock().unwrap().take() {
            hook();
        }
        let boot = self.boot();
        let report_data = sbc3::report_data(sbc3::STAGE_BOOT, &challenge, &boot.sha256());
        let mut evidence = synthetic::attestation(&report_data);
        if self
            .wrong_hosts
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            // A report of version 5 whose CPUID names no packaged product (T §22.2).
            let mut document: Value = rmp_serde::from_slice(&evidence).unwrap();
            let report = &mut document["platform"]["data"]["report"];
            report[0] = json!(5);
            report[0x188] = json!(0x17);
            report[0x189] = json!(0x00);
            evidence = crate::tests::tls_fixture::messagepack(&document);
        }
        let mut body = Vec::new();
        let mut w = canon::obj(&mut body);
        canon::hex(w.key("challenge"), &challenge);
        canon::array(w.key("collateral"), &[synthetic::collateral()], |o, c| {
            canon::hex(o, c)
        });
        canon::hex(w.key("evidence"), &evidence);
        boot.encode(w.key("record"));
        w.end();
        let leaf = self.tls.lock().unwrap().leaf_der.clone();
        Ok((body, leaf))
    }
}

fn daughter_module(
    state: Arc<Mutex<State>>,
    target: Arc<DaughterTarget>,
    tenant: Option<[u8; 32]>,
) -> Arc<Deployment> {
    measured_daughter_module(
        state,
        target,
        tenant,
        synthetic::measurements(daughter_release()),
    )
}

/// The module that loads a bundle of this daughter with these hosting profiles.
fn load(
    state: Arc<Mutex<State>>,
    target: Arc<DaughterTarget>,
    measurements: Vec<u8>,
    hosting_profiles: Vec<HostingProfile>,
) -> Result<Arc<Deployment>, String> {
    let daughter = DaughterRelease {
        release_id: daughter_release(),
        platform: verifier::Platform::Snp,
        measurements,
        image: DAUGHTER_IMAGE.to_vec(),
        hosting_profiles,
    };
    load_release(state, target, daughter)
}

/// The module that loads a bundle of exactly this daughter release.
fn load_release(
    state: Arc<Mutex<State>>,
    target: Arc<DaughterTarget>,
    daughter: DaughterRelease,
) -> Result<Arc<Deployment>, String> {
    let miner = Sha256::digest(IMAGE).into();
    let mut policy = synthetic::trust();
    policy.snp.uki = SyntheticSnp::new().policy(miner).snp.uki;
    let collateral: verifier::Collateral =
        serde_json::from_slice(&synthetic::collateral()).unwrap();
    Deployment::new_for_test(
        DeploymentInputs {
            profiles_json: serde_json::to_vec(&json!({"v":1,"profiles":{"dummy":{"plugin":"dummy",
                "origins":{"api":"https://dummy.invalid"},"params":{"plan":{"name":"packaged-default"}}},
                "dummy-sandbox":{"plugin":"dummy","origins":{"api":"https://dummy.invalid"},
                "params":{"plan":{"name":"daughter-default"}}}}}))
            .unwrap(),
            releases: vec![Release {
                release_id: miner,
                image: IMAGE.to_vec(),
            }],
            daughters: vec![daughter],
            policy,
            collateral: vec![collateral],
            module_release_id: MODULE_RELEASE,
            verifier_executables: vec![],
        },
        vec![Box::new(DummyConsole(state))],
        Arc::new(FixtureAttestor::default()),
        target,
        Origins::new,
        TestOptions {
            origins_client: reqwest::Client::builder().no_proxy().build().unwrap(),
            nonces: vec![[0x55; 32]; 64],
            now_seconds: synthetic::NOW,
            poll_interval: Duration::from_secs(10),
        },
    )
}

/// A module with these packaged daughter reference measurements.
fn measured_daughter_module(
    state: Arc<Mutex<State>>,
    target: Arc<DaughterTarget>,
    tenant: Option<[u8; 32]>,
    measurements: Vec<u8>,
) -> Arc<Deployment> {
    let deployment = load(
        state,
        target,
        measurements,
        vec![
            hosting_profile("dummy", Route::Module),
            hosting_profile("other", Route::Module),
            hosting_profile("dummy-sandbox", Route::Module),
            hosting_profile("dummy", direct_route()),
        ],
    )
    .unwrap();
    let binding = binding_request(&owner(), &deployment.status());
    deployment
        .core
        .bind_owner(serde_json::from_value(binding).unwrap())
        .unwrap();
    install(&deployment, TOKEN.as_bytes(), tenant);
    deployment
}

/// The provider state `secret()` leaves: the core's active session and the tenant digest
/// stored with exactly that session.
fn install(deployment: &Deployment, token: &[u8], tenant: Option<[u8; 32]>) {
    install_at(deployment, "dummy", token, tenant);
}

fn install_at(deployment: &Deployment, id: &str, token: &[u8], tenant: Option<[u8; 32]>) {
    let provider = &deployment.providers[id];
    let session = Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(Zeroizing::new(token.to_vec())),
    });
    *provider.session.write().unwrap() = Some(session.clone());
    *provider.tenant.write().unwrap() = tenant.map(|tenant| (session, tenant));
}

fn target(order: u64) -> Arc<DaughterTarget> {
    Arc::new(DaughterTarget {
        tls: Mutex::new(SyntheticSnp::new()),
        hosting_profile: Mutex::new([0x58; 32]),
        order: order.into(),
        challenges: Mutex::new(vec![]),
        port: Default::default(),
        unanswered: Default::default(),
        wrong_hosts: Default::default(),
        pause_boot: AtomicBool::new(false),
        on_boot: Mutex::new(None),
    })
}

fn daughter_chain(facts: Facts) -> Chain {
    let chain = Chain::new(vec![daughter_event()]);
    chain.snapshot.lock().unwrap().daughters = vec![facts];
    #[cfg(feature = "test-certificates")]
    chain.snapshot.lock().unwrap().undisposed.insert(1, false);
    chain
}

fn tda2(chain: &Chain) -> Vec<(answer::Answer, answer::Daughter)> {
    chain
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|sent| answer::decode_daughter(&sent.answer).unwrap())
        .collect()
}

/// T §22.7: the guest is asked while the module inspects its machine, after pauses of 1 s, 2 s, 3 s
/// and so on, each time with a fresh challenge.
#[tokio::test(start_paused = true)]
async fn a_silent_daughter_is_tried_and_inspected_after_growing_pauses_until_it_answers() {
    const SILENT: usize = 20;
    let (s, t) = (state(vec![Attempt::Success]), target(1));
    t.unanswered.store(SILENT, Ordering::Relaxed);
    let mut m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    let controls = Arc::get_mut(&mut m).unwrap().controls.as_mut().unwrap();
    controls.poll_interval = Duration::from_secs(1);
    controls.nonces.get_mut().unwrap().clear();
    let c = daughter_chain(facts());
    let started = tokio::time::Instant::now();
    step(&m, &c).await;
    let pauses = SILENT * (SILENT + 1) / 2;
    assert_eq!(started.elapsed(), Duration::from_secs(pauses as u64));
    let challenges = t.challenges.lock().unwrap().clone();
    assert_eq!(challenges.len(), SILENT + 1);
    let fresh: std::collections::BTreeSet<_> = challenges.iter().collect();
    assert_eq!(fresh.len(), challenges.len());
    let calls = s.lock().unwrap().calls.clone();
    let inspections = calls.iter().filter(|call| *call == "inspect:123").count();
    // The last inspection would come with the answer.
    assert_eq!(inspections, SILENT - 1, "{calls:?}");
    let answers = tda2(&c);
    assert_eq!(answers.len(), 1);
    assert!(matches!(answers[0].0.body, AnswerBody::Success { .. }));
}

/// One module holds two providers of one plugin, each with its own plan and console key: the
/// miner's orders use the first and the daughter's the second.
#[tokio::test(start_paused = true)]
async fn a_daughter_uses_the_plan_and_key_of_its_own_provider_of_the_same_plugin() {
    let s = state(vec![Attempt::Success]);
    // Every console call must hold the second provider's key.
    s.lock().unwrap().expected_token = Some(SECOND_TOKEN.as_bytes().to_vec());
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let mut facts = facts();
    facts.order.provider_name = "dummy-sandbox".into();
    let c = daughter_chain(facts);
    c.snapshot.lock().unwrap().orders[0].provider = "dummy-sandbox".into();

    // The other provider's key does not serve the order.
    step(&m, &c).await;
    assert!(s.lock().unwrap().calls.is_empty());
    assert!(m.status()["providers"]["dummy-sandbox"]
        .get("daughters")
        .is_none());

    // The operator's key delivery names the provider.
    let sealed = secret_request(
        &owner(),
        &m.status(),
        "provider_credential",
        "dummy-sandbox",
        1,
        SECOND_TOKEN.as_bytes(),
    );
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/secrets")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(serde_json::to_vec(&sealed).unwrap()))
        .unwrap();
    assert!(crate::secret(axum::extract::State(m.clone()), request)
        .await
        .is_ok());
    // The console double proves no tenant.
    let provider = &m.providers["dummy-sandbox"];
    let session = provider.session.read().unwrap().clone().unwrap();
    *provider.tenant.write().unwrap() = Some((session, TENANT));
    let profile = hosting_profile("dummy-sandbox", Route::Module).sha256();
    assert_eq!(
        m.status()["providers"]["dummy-sandbox"]["daughters"][0]["hosting_profile_sha256"],
        hex::encode(profile)
    );
    step(&m, &c).await;
    assert_eq!(
        s.lock().unwrap().plans,
        [json!({"name":"daughter-default"})]
    );
    assert_eq!(tda2(&c).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_proved_daughter_order_is_certified_by_its_boot_and_answered_with_tda2() {
    let s = state(vec![Attempt::Success]);
    let t = target(1);
    let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    let c = daughter_chain(facts());
    step(&m, &c).await;
    let sent = tda2(&c);
    assert_eq!(sent.len(), 1);
    let (answer, d) = &sent[0];
    assert!(
        matches!(&answer.body, AnswerBody::Success { machine_id, address, .. }
        if machine_id == "123" && opened(&answer.wallet, address) == Some(given(&s)))
    );
    assert_eq!(
        (answer.order, answer.wallet, answer.attempt),
        (1, [0x39; 64], 1)
    );
    assert_eq!(
        *d,
        answer::Daughter {
            order_contract: order_contract(),
            provider: 3,
            release_id: daughter_release(),
            generation: GENERATION,
            mode: 0,
            original_answer_sha256: [0; 32],
            boot_sha256: t.boot().sha256(),
        }
    );
    assert_eq!(t.challenges.lock().unwrap().len(), 1);
    // V12 summarises the TDA2 like a TDA1; its success completes the order.
    c.acknowledge();
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_boot_of_another_allocation_is_a_failure_with_a_zero_boot_hash() {
    let s = state(vec![Attempt::Success]);
    let m = daughter_module(s.clone(), target(9), Some(TENANT));
    let c = daughter_chain(facts());
    step(&m, &c).await;
    let sent = tda2(&c);
    assert!(matches!(
        &sent[0].0.body,
        AnswerBody::Failure {
            step: Step::Certify,
            ..
        }
    ));
    assert_eq!(sent[0].1.boot_sha256, [0; 32]);
}

#[tokio::test(start_paused = true)]
async fn no_provisioning_without_the_proved_order_scope_and_serving_generation() {
    let mut cases: Vec<(Facts, Option<[u8; 32]>)> = Vec::new();
    let mut f = facts();
    f.buyer = BuyerOrder::Unknown;
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.buyer = ACTIVE;
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.buyer = BuyerOrder::Pending {
        order: [0x52; 64],
        customer_pubkey: [0x53; 32],
        nonce: [0x54; 32],
        init_hash: [0x56; 32],
        seller_wallet: [0x57; 64],
        seconds: 14_400,
        paid_at: 0,
        rent: 10,
    };
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.serving = None;
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.serving = Some((MODULE_RELEASE, GENERATION + 1));
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.order.module_release_id = [0x72; 32];
    f.serving = Some(([0x72; 32], GENERATION));
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.retired = true;
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.recorded = Some([1; 32]);
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.order.ordering_wallet = [0x3a; 64];
    cases.push((f, Some(TENANT)));
    // The R2 provider and release against the `deploy.order`.
    let mut f = facts();
    f.order.provider_name = "other".into();
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.order.release_id = [0xd9; 32];
    cases.push((f, Some(TENANT)));
    // The buyer order, owner and nonce against the R2 lease; a buyer order that selects
    // another seller than the R2 order's service (seller B) is never provisioned.
    for change in 0..4 {
        let mut f = facts();
        if let BuyerOrder::Pending {
            order,
            customer_pubkey,
            nonce,
            seller_wallet,
            ..
        } = &mut f.buyer
        {
            match change {
                0 => order[0] ^= 1,
                1 => customer_pubkey[0] ^= 1,
                2 => nonce[0] ^= 1,
                _ => seller_wallet[0] ^= 1,
            }
        }
        cases.push((f, Some(TENANT)));
    }
    // The console scope: no session tenant proof, or another tenant.
    cases.push((facts(), None));
    cases.push((facts(), Some([0x7f; 32])));
    for (i, (f, tenant)) in cases.into_iter().enumerate() {
        let s = state(vec![]);
        let m = daughter_module(s.clone(), target(1), tenant);
        let c = daughter_chain(f);
        step(&m, &c).await;
        assert!(s.lock().unwrap().plans.is_empty(), "case {i}");
        assert!(c.sent.lock().unwrap().is_empty(), "case {i}");
        if tenant != Some(TENANT) {
            assert!(s.lock().unwrap().calls.is_empty(), "case {i}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_restart_answers_a_daughter_order_with_tda2() {
    let s = state(vec![]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = daughter_chain(facts());
    c.prime_live.store(false, Ordering::Relaxed);
    step(&m, &c).await;
    let sent = tda2(&c);
    assert!(
        matches!(&sent[0].0.body, AnswerBody::Failure { code, step: Step::Request, .. }
        if code == "restarted")
    );
    assert_eq!(sent[0].1.boot_sha256, [0; 32]);
}

/// The facts of a recorded delivery whose original TDA2 the first test produced.
async fn delivered() -> (
    Arc<Mutex<State>>,
    Arc<DaughterTarget>,
    Arc<Deployment>,
    Chain,
) {
    let s = state(vec![Attempt::Success]);
    let t = target(1);
    let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    delivered_by(s, t, m).await
}

async fn delivered_by(
    s: Arc<Mutex<State>>,
    t: Arc<DaughterTarget>,
    m: Arc<Deployment>,
) -> (
    Arc<Mutex<State>>,
    Arc<DaughterTarget>,
    Arc<Deployment>,
    Chain,
) {
    let c = daughter_chain(facts());
    step(&m, &c).await;
    let original = c.sent.lock().unwrap()[0].answer.clone();
    c.acknowledge();
    {
        let mut view = c.snapshot.lock().unwrap();
        let f = &mut view.daughters[0];
        f.recorded = Some(Sha256::digest(&original).into());
        f.delivery = Some(original);
    }
    step(&m, &c).await;
    (s, t, m, c)
}

#[tokio::test(start_paused = true)]
async fn a_daughter_recheck_sends_mode_1_with_the_original_order_and_delivery_hash() {
    let (_, t, m, c) = delivered().await;
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    let request = json!({"provider":"dummy","machine_id":"123"});
    let certified = crate::recheck(
        axum::extract::State(m.clone()),
        signed_recheck(&m, &request),
    )
    .await
    .unwrap_or_else(|e| panic!("recheck failed: {}", e.code));
    assert_eq!(certified.0["machine_id"], "123");
    m.send_rechecks(&c, &chain_inputs()).await;
    let sent = tda2(&c);
    let (answer, d) = sent.last().unwrap();
    assert_eq!(
        (answer.order, answer.attempt, answer.wallet),
        (1, 1, [0x39; 64])
    );
    assert_eq!((d.mode, d.original_answer_sha256), (1, recorded));
    assert_eq!(d.boot_sha256, t.boot().sha256());
    // Another machine of this operator is no recorded daughter delivery.
    let other = json!({"provider":"dummy","machine_id":"124"});
    assert!(
        crate::recheck(axum::extract::State(m.clone()), signed_recheck(&m, &other))
            .await
            .is_err()
    );
    // T §22: "the exact console machine and provider in the original certified and recorded delivery
    // for this operator": the same number at another provider, or in the order contract of another
    // operator, is none.
    let sent = c.sent.lock().unwrap().len();
    install_at(&m, "dummy-sandbox", TOKEN.as_bytes(), Some(TENANT));
    let elsewhere = json!({"provider":"dummy-sandbox","machine_id":"123"});
    let of_another_operator = || {
        let view = &mut *c.snapshot.lock().unwrap();
        view.orders[0].order_contract[63] ^= 1;
        let facts = &mut view.daughters[0];
        facts.order.order_contract[63] ^= 1;
        let original = facts.delivery.as_ref().unwrap();
        let (answer, mut d) = answer::decode_daughter(original).unwrap();
        d.order_contract = facts.order.order_contract;
        let bytes = answer::encode_daughter(&answer, &d).unwrap();
        facts.recorded = Some(Sha256::digest(&bytes).into());
        facts.delivery = Some(bytes);
    };
    for foreign in [false, true] {
        let request = if foreign { &request } else { &elsewhere };
        if foreign {
            of_another_operator();
            step(&m, &c).await;
        }
        let refused =
            crate::recheck(axum::extract::State(m.clone()), signed_recheck(&m, request)).await;
        assert!(refused.is_err_and(|e| e.code == "not_found"), "{foreign}");
        m.send_rechecks(&c, &chain_inputs()).await;
        assert_eq!(c.sent.lock().unwrap().len(), sent, "{foreign}");
    }
    of_another_operator();
    // A delivery whose bytes are not the R7 recorded digest is no recorded delivery, and a
    // daughter never gets a miner recheck.
    c.snapshot.lock().unwrap().daughters[0].recorded = Some([0x0d; 32]);
    step(&m, &c).await;
    let sent = c.sent.lock().unwrap().len();
    assert!(crate::recheck(
        axum::extract::State(m.clone()),
        signed_recheck(&m, &request)
    )
    .await
    .is_err_and(|e| e.code == "not_found"));
    m.send_rechecks(&c, &chain_inputs()).await;
    assert_eq!(c.sent.lock().unwrap().len(), sent);
}

/// T §22, `POST /v1/recheck`: the orders that one machine served in turn name the same machine id.
/// The recheck is of the latest delivery, whatever the place of its order, and never of a replaced
/// one, also when the latest one is deleted.
#[tokio::test(start_paused = true)]
async fn a_recheck_of_a_shared_machine_is_of_its_latest_delivery() {
    // The place of the earlier delivery among the facts: its order came before or after.
    for (place, earlier) in [(0, 2), (1, 3)] {
        let (_, _, m, c) = delivered().await;
        {
            // The same machine delivered `earlier` one second before this order.
            let mut view = c.snapshot.lock().unwrap();
            let mut replaced = view.daughters[0].clone();
            replaced.order.order = earlier;
            let bytes = replaced.delivery.as_ref().unwrap();
            let (mut answer, daughter) = answer::decode_daughter(bytes).unwrap();
            answer.order = earlier;
            let AnswerBody::Success { certificate, .. } = &mut answer.body else {
                unreachable!()
            };
            let mut preimage = hex::decode(&certificate.preimage).unwrap();
            let at = u64::from_be_bytes(preimage[148..].try_into().unwrap()) - 1;
            preimage[148..].copy_from_slice(&at.to_be_bytes());
            certificate.preimage = hex::encode(preimage);
            let bytes = answer::encode_daughter(&answer, &daughter).unwrap();
            replaced.recorded = Some(Sha256::digest(&bytes).into());
            replaced.delivery = Some(bytes);
            view.daughters.insert(place, replaced);
        }
        step(&m, &c).await;
        let found = m.delivered_daughter("dummy", "123").unwrap();
        assert_eq!(found.order.order, 1, "place {place}");
        let request = json!({"provider":"dummy","machine_id":"123"});
        let certified = crate::recheck(
            axum::extract::State(m.clone()),
            signed_recheck(&m, &request),
        )
        .await;
        assert!(certified.is_ok(), "place {place}");
        for facts in &mut c.snapshot.lock().unwrap().daughters {
            facts.deleted = facts.order.order == 1;
        }
        step(&m, &c).await;
        assert_eq!(m.delivered_daughter("dummy", "123"), None);
    }
}

/// Extensions X12, T §22.5: on a module rekey the operator's recheck certifies the same
/// daughter under its successor TLS key, and mode 1 names that fresh Boot.
#[tokio::test(start_paused = true)]
async fn a_rekeyed_daughter_recheck_names_the_successor_boot() {
    let (_, t, m, c) = delivered().await;
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    let original = t.boot().sha256();
    *t.tls.lock().unwrap() = SyntheticSnp::new();
    let successor = t.boot().sha256();
    assert_ne!(original, successor);
    let request = json!({"provider":"dummy","machine_id":"123"});
    let certified = crate::recheck(
        axum::extract::State(m.clone()),
        signed_recheck(&m, &request),
    )
    .await
    .unwrap_or_else(|e| panic!("recheck failed: {}", e.code));
    assert_eq!(certified.0["machine_id"], "123");
    m.send_rechecks(&c, &chain_inputs()).await;
    let sent = tda2(&c);
    let (answer, d) = sent.last().unwrap();
    assert_eq!((answer.order, answer.attempt), (1, 1));
    assert_eq!((d.mode, d.original_answer_sha256), (1, recorded));
    assert_eq!(d.boot_sha256, successor);
}

pub(super) fn signed_recheck(
    m: &Deployment,
    body: &Value,
) -> axum::http::Request<axum::body::Body> {
    let body = serde_json::to_vec(body).unwrap();
    let nonce = m.request_nonce().value;
    let signature = request_signature(&owner(), "POST", "/v1/recheck", &body, &nonce);
    axum::http::Request::post("/v1/recheck")
        .header("request-nonce", hex::encode(nonce))
        .header("request-sig", signature)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_delivered_daughter_disposal_deletes_its_resources_and_signs_tdd1() {
    let (s, _, m, c) = delivered().await;
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    step(&m, &c).await;
    let calls = s.lock().unwrap().calls.clone();
    assert!(calls.contains(&"delete-machine:123".to_owned()));
    assert!(calls.contains(&"delete-image:456".to_owned()));
    let sent = c.sent.lock().unwrap().last().unwrap().clone();
    let d = answer::decode_disposal(&sent.answer).unwrap();
    assert_eq!(
        d,
        answer::Disposal {
            module_pubkey: m.core.signing_pubkey(),
            module_release_id: MODULE_RELEASE,
            module_generation: GENERATION,
            order_contract: order_contract(),
            ordering_wallet: [0x39; 64],
            order: 1,
            provider: 3,
            daughter_release_id: daughter_release(),
            delivery_answer_sha256: recorded,
            machine_id_sha256: Sha256::digest(b"123").into(),
            image_id_sha256: Sha256::digest(b"456").into(),
            outcome: 0,
        }
    );
    // Sent once until R7 completes it.
    let count = c.sent.lock().unwrap().len();
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), count);
}

/// Canon Changes C6.1: a serving successor of the same operator cleans up for the frozen request of
/// an order of the earlier module, and signs its own release and generation; a module that does
/// not serve deletes and signs nothing.
#[tokio::test(start_paused = true)]
async fn a_serving_successor_disposes_an_order_of_the_earlier_module() {
    let successor = ([0x77; 32], GENERATION + 1);
    for serves in [false, true] {
        let (s, t, _, c) = delivered().await;
        let mut m = daughter_module(s.clone(), t, Some(TENANT));
        Arc::get_mut(&mut m).unwrap().module_release_id = successor.0;
        let recorded = {
            let mut view = c.snapshot.lock().unwrap();
            let facts = &mut view.daughters[0];
            assert_eq!(facts.order.module_release_id, MODULE_RELEASE);
            facts.delete = facts.recorded;
            if serves {
                facts.serving = Some(successor);
            }
            facts.recorded.unwrap()
        };
        let before = c.sent.lock().unwrap().len();
        step(&m, &c).await;
        step(&m, &c).await;
        let sent = c.sent.lock().unwrap()[before..].to_vec();
        if !serves {
            assert!(deletions(&s).is_empty() && sent.is_empty());
            continue;
        }
        assert_eq!(deletions(&s), ["delete-machine:123", "delete-image:456"]);
        assert_eq!(sent.len(), 1);
        let d = answer::decode_disposal(&sent[0].answer).unwrap();
        assert_eq!((d.module_release_id, d.module_generation), successor);
        assert_eq!(d.module_pubkey, m.core.signing_pubkey());
        assert_eq!((d.order, d.delivery_answer_sha256), (1, recorded));
        assert_eq!(d.outcome, 0);
    }
}

/// The deletions that the console was asked for.
fn deletions(s: &Mutex<State>) -> Vec<String> {
    let calls = s.lock().unwrap().calls.clone();
    let deletes = |call: &String| call.starts_with("delete-");
    calls.into_iter().filter(deletes).collect()
}

/// S6: "do not certify absence from machine/image list alone": a listing without them proves no
/// absence of the machine and image that the recorded delivery names, that a failed attempt left,
/// or, after a restart, that "a Nitro answer that did not become recorded delivery" names
/// (T §22.6). TDD1 waits until each of them is deleted by its ID.
#[tokio::test(start_paused = true)]
async fn an_empty_listing_proves_no_absence_of_a_known_machine_or_image() {
    for case in ["delivered", "failed", "undelivered"] {
        let (s, m, c, once) = if case == "delivered" {
            let (s, _, m, c) = delivered().await;
            (s, m, c, ["delete-machine:123", "delete-image:456"])
        } else if case == "undelivered" {
            let (s, t, _, c) = delivered().await;
            {
                let facts = &mut c.snapshot.lock().unwrap().daughters[0];
                facts.undelivered = vec![facts.delivery.take().unwrap()];
                facts.recorded = None;
            }
            // Nothing of the earlier process is left. The console, too, cannot account for its
            // operations: only the recorded success proves them terminal.
            c.prime_live.store(false, Ordering::Relaxed);
            let m = daughter_module(s.clone(), t, Some(TENANT));
            (s, m, c, ["delete-machine:123", "delete-image:456"])
        } else {
            let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("455"));
            let s = state(vec![failed]);
            let m = daughter_module(s.clone(), target(1), Some(TENANT));
            let c = daughter_chain(facts());
            step(&m, &c).await;
            c.acknowledge();
            (s, m, c, ["delete-machine:123", "delete-image:455"])
        };
        {
            let mut view = c.snapshot.lock().unwrap();
            let facts = &mut view.daughters[0];
            facts.buyer = BuyerOrder::Closed;
            facts.delete = Some(facts.recorded.unwrap_or_default());
            let mut s = s.lock().unwrap();
            s.fail_deletes = true;
            s.labelled.clear();
            s.machines.clear();
            s.images.clear();
        }
        let sent = c.sent.lock().unwrap().len();
        for _ in 0..2 {
            tokio::time::advance(RETRY).await;
            step(&m, &c).await;
            assert_eq!(c.sent.lock().unwrap().len(), sent, "{case}");
        }
        assert_eq!(deletions(&s), [once, once].concat());
        s.lock().unwrap().fail_deletes = false;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(deletions(&s), [once, once, once].concat());
        let answers = c.sent.lock().unwrap();
        assert_eq!(answers.len(), sent + 1);
        let disposal = answer::decode_disposal(&answers[sent].answer).unwrap();
        assert_eq!(disposal.outcome, 0);
    }
}

/// Market D5, T §22.6 "Deletion after the funded order ended": the module deletes the host of a
/// recorded delivery once its buyer order is CLOSED or past its paid end, with no release, request
/// or answer, also after a restart; nothing less than that proof permits it. A later R7 request
/// still gets its TDD1.
#[tokio::test(start_paused = true)]
async fn the_module_deletes_the_host_of_an_ended_order_by_itself() {
    let at = |ends_at| BuyerOrder::Active { ends_at };
    for (closed, restarted) in [(true, false), (true, true), (false, false), (false, true)] {
        let (s, t, mut m, c) = delivered().await;
        let sent = c.sent.lock().unwrap().len();
        let now = c.snapshot.lock().unwrap().block_time;
        let set = |buyer| c.snapshot.lock().unwrap().daughters[0].buyer = buyer;
        let pending = facts().buyer;
        for kept in [pending, at(now + 1), BuyerOrder::Unknown] {
            set(kept);
            step(&m, &c).await;
            tokio::time::advance(RETRY).await;
        }
        set(if closed { BuyerOrder::Closed } else { at(now) });
        c.fail_snapshot.store(true, Ordering::Relaxed);
        assert!(m.process_chain(&c, &chain_inputs()).await.is_err());
        assert!(deletions(&s).is_empty(), "{closed} {restarted}");
        c.fail_snapshot.store(false, Ordering::Relaxed);
        if restarted {
            m = daughter_module(s.clone(), t.clone(), Some(TENANT));
            c.prime_live.store(false, Ordering::Relaxed);
        }
        // A failed deletion stays due after a pause; a confirmed one is the last.
        s.lock().unwrap().fail_deletes = true;
        step(&m, &c).await;
        step(&m, &c).await;
        s.lock().unwrap().fail_deletes = false;
        let once = ["delete-machine:123", "delete-image:456"];
        assert_eq!(deletions(&s), once, "{closed} {restarted}");
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(deletions(&s), [once, once].concat());
        let calls = s.lock().unwrap().calls.len();
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(s.lock().unwrap().calls.len(), calls);
        assert_eq!(c.sent.lock().unwrap().len(), sent, "no answer");

        let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
        c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
        step(&m, &c).await;
        assert!(s.lock().unwrap().calls.len() > calls, "absent again");
        let last = c.sent.lock().unwrap().last().unwrap().answer.clone();
        let disposal = answer::decode_disposal(&last).unwrap();
        assert_eq!((disposal.order, disposal.outcome), (1, 0));
        assert_eq!(disposal.delivery_answer_sha256, recorded);
    }
}

/// An attempt that ended at the provider leaves nothing once its buyer order ended, also without
/// a delivery or a finalized deploy.result. Both cleanup paths read the same listing.
#[tokio::test(start_paused = true)]
async fn an_undelivered_order_that_closed_leaves_nothing() {
    for (stage, image, expected) in [
        (DeployStep::Order, None, &["delete-machine:123"][..]),
        (DeployStep::Upload, None, &["delete-machine:123"][..]),
        (
            DeployStep::Start,
            Some("456"),
            &["delete-machine:123", "delete-image:456"][..],
        ),
    ] {
        for disposal in [false, true] {
            let s = state(vec![Attempt::Fail(stage, Some("123"), image)]);
            let m = daughter_module(s.clone(), target(1), Some(TENANT));
            let c = daughter_chain(facts());
            step(&m, &c).await;
            if disposal {
                c.acknowledge();
            }
            assert!(deletions(&s).is_empty());
            {
                let mut view = c.snapshot.lock().unwrap();
                view.daughters[0].buyer = BuyerOrder::Closed;
                view.daughters[0].delete = disposal.then_some([0; 32]);
            }
            step(&m, &c).await;
            assert_eq!(deletions(&s), expected, "{stage:?} {disposal}");
            assert_eq!(s.lock().unwrap().plans.len(), 1);
            let sent = c.sent.lock().unwrap();
            assert_eq!(sent.len(), 1 + usize::from(disposal));
            if disposal {
                assert_eq!(answer::decode_disposal(&sent[1].answer).unwrap().outcome, 0);
            }
        }
    }
}

/// T section 22.7: what an unanswered purchase and its upload left is deleted as soon as the
/// order ended and the listing shows it, also by a module that started later.
#[tokio::test(start_paused = true)]
async fn an_unanswered_purchase_leaves_nothing_after_the_order() {
    for (restart, disposal) in [(false, false), (true, false), (false, true), (true, true)] {
        let s = state(vec![Attempt::TransportCreate]);
        let t = target(1);
        let mut m = daughter_module(s.clone(), t.clone(), Some(TENANT));
        let c = daughter_chain(facts());
        step(&m, &c).await;
        assert!(tda2(&c).is_empty());
        c.acknowledge();
        {
            let mut view = c.snapshot.lock().unwrap();
            view.daughters[0].buyer = BuyerOrder::Closed;
            view.daughters[0].delete = disposal.then_some([0; 32]);
        }
        let label = crate::orders::order_label(&order_contract(), 1);
        s.lock().unwrap().labelled.insert(
            label,
            ConsoleResources {
                machine_ids: vec!["777".into()],
                image_ids: vec!["778".into()],
            },
        );
        if restart {
            m = daughter_module(s.clone(), t, Some(TENANT));
            c.prime_live.store(false, Ordering::Relaxed);
        }
        let sent = c.sent.lock().unwrap().len();
        step(&m, &c).await;
        assert_eq!(deletions(&s), ["delete-machine:777", "delete-image:778"]);
        let answers = c.sent.lock().unwrap();
        assert_eq!(answers.len(), sent + usize::from(disposal));
    }
}

/// A span longer than any that the module keeps.
const HOUR: Duration = Duration::from_secs(3600);

/// T section 22.7: no elapsed time ends an attempt; a late answer still delivers.
#[tokio::test(start_paused = true)]
async fn a_late_answer_of_the_provider_still_delivers() {
    let s = state(vec![Attempt::Success]);
    s.lock().unwrap().deployment_delay = Some(HOUR * 24);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = daughter_chain(facts());
    step(&m, &c).await;
    assert!(
        matches!(&tda2(&c)[0].0.body, AnswerBody::Success { machine_id, .. } if machine_id == "123")
    );
    assert!(deletions(&s).is_empty());
}

/// Market D4: a failure that repeating cannot cure is the last one: the module frees the server
/// and orders nothing more, also after a restart, and the answer names the reason. Any other
/// failure is followed by the next attempt.
#[tokio::test(start_paused = true)]
async fn a_failure_that_repeating_cannot_cure_ends_the_order_at_once() {
    use PluginError::{BadCredential, BadRequest, Provider};
    type Refusal = (fn() -> PluginError, &'static str, bool);
    let refusals: [Refusal; 13] = [
        (|| Provider(400), "provider_rejected_400", true),
        (|| Provider(401), "provider_rejected_401", true),
        (|| Provider(402), "provider_rejected_402", true),
        (|| Provider(403), "provider_rejected_403", true),
        (|| Provider(404), "provider_rejected_404", true),
        (PluginError::invalid, "provider_rejected_422", true),
        (|| BadRequest("plan".into()), "rejected_by_plugin", false),
        (|| BadCredential("token".into()), "bad_secret", false),
        (|| Provider(405), "provider_refused_405", false),
        (|| Provider(409), "provider_refused_409", false),
        (|| Provider(422), "provider_refused_422", false),
        (|| Provider(423), "provider_refused_423", false),
        (PluginError::switched_off, "guest_switched_off", false),
    ];
    for (error, reason, last) in refusals {
        for step_of in [
            DeployStep::Request,
            DeployStep::Order,
            DeployStep::Upload,
            DeployStep::Start,
        ] {
            let s = state(vec![Attempt::Refused(step_of, error), Attempt::Success]);
            let t = target(1);
            let mut m = daughter_module(s.clone(), t.clone(), Some(TENANT));
            let c = daughter_chain(facts());
            step(&m, &c).await;
            c.acknowledge();
            let failed = tda2(&c)[0].0.body.clone();
            assert!(
                matches!(&failed, AnswerBody::Failure { code, .. } if code == reason),
                "{failed:?}"
            );
            step(&m, &c).await;
            if last {
                assert_eq!(deletions(&s), ["delete-machine:123"], "{reason}");
                m = daughter_module(s.clone(), t, Some(TENANT));
                c.prime_live.store(false, Ordering::Relaxed);
                step(&m, &c).await;
            }
            if !last {
                tokio::time::advance(Duration::from_secs(1)).await;
                step(&m, &c).await;
            }
            let expected = if last { 1 } else { 2 };
            assert_eq!(s.lock().unwrap().plans.len(), expected, "{reason}");
            assert_eq!(c.sent.lock().unwrap().len(), expected, "{reason}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn d4_unanswered_calls_never_fill_the_pair() {
    for k in 1..=6 {
        let mut attempts = vec![
            Attempt::UnknownCreate,
            Attempt::TransportCreate,
            Attempt::Refused(DeployStep::Request, || PluginError::Provider(408)),
            Attempt::Refused(DeployStep::Request, || PluginError::Provider(429)),
            Attempt::Refused(DeployStep::Request, || PluginError::Provider(502)),
            Attempt::Refused(DeployStep::Request, PluginError::unreadable),
        ];
        attempts.truncate(k);
        attempts.push(Attempt::Success);
        let s = state(attempts);
        let m = daughter_module(s, target(1), Some(TENANT));
        let c = daughter_chain(facts());
        for _ in 0..k {
            step(&m, &c).await;
            assert!(tda2(&c).is_empty());
            tokio::time::advance(RETRY * 2).await;
        }
        step(&m, &c).await;
        assert!(matches!(tda2(&c)[0].0.body, AnswerBody::Success { .. }));
    }
}

#[tokio::test(start_paused = true)]
async fn d4_repeated_local_rejection_stays_open() {
    let bad = Attempt::Refused(DeployStep::Request, || {
        PluginError::BadRequest("local".into())
    });
    let s = state(vec![bad.clone(), bad, Attempt::Success]);
    let m = daughter_module(s, target(1), Some(TENANT));
    let c = daughter_chain(facts());
    for _ in 0..2 {
        step(&m, &c).await;
        c.acknowledge();
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
    }
    step(&m, &c).await;
    assert!(matches!(tda2(&c)[2].0.body, AnswerBody::Success { .. }));
}

#[tokio::test(start_paused = true)]
async fn d4_the_same_unfit_answer_twice_ends_the_order() {
    let sold_out = Attempt::Refused(DeployStep::Order, || {
        PluginError::Transport("synthetic: the plan is sold out".into())
    });
    let other = Attempt::Refused(DeployStep::Order, || {
        PluginError::Transport("synthetic: the machine has no address".into())
    });
    for (attempts, repeated) in [
        (vec![sold_out.clone(), sold_out.clone()], true),
        (vec![sold_out, other], false),
    ] {
        let s = state([attempts, vec![Attempt::Success]].concat());
        let m = daughter_module(s.clone(), target(1), Some(TENANT));
        let c = daughter_chain(facts());
        for _ in 0..3 {
            step(&m, &c).await;
            c.acknowledge();
            step(&m, &c).await;
            tokio::time::advance(RETRY).await;
        }
        let answers = tda2(&c);
        let AnswerBody::Failure { code, .. } = &answers[1].0.body else {
            panic!("the second attempt succeeded");
        };
        assert_eq!(code.starts_with("repeat_provider_answer_"), repeated);
        assert!(code.len() <= 32, "{code}");
        assert_eq!(s.lock().unwrap().plans.len(), if repeated { 2 } else { 3 });
    }
}

#[tokio::test(start_paused = true)]
async fn d4_a_locked_machine_and_a_removed_grant_never_fill_the_pair() {
    for fault in [PluginError::locked as fn() -> PluginError, || {
        PluginError::Transport("provider grant removed".into())
    }] {
        let bad = Attempt::Refused(DeployStep::Request, fault);
        let s = state(vec![bad.clone(), bad, Attempt::Success]);
        let m = daughter_module(s, target(1), Some(TENANT));
        let c = daughter_chain(facts());
        for _ in 0..2 {
            step(&m, &c).await;
            c.acknowledge();
            step(&m, &c).await;
            tokio::time::advance(RETRY).await;
        }
        step(&m, &c).await;
        assert!(matches!(tda2(&c)[2].0.body, AnswerBody::Success { .. }));
    }
}

#[tokio::test(start_paused = true)]
async fn d4_same_failure_after_restart() {
    let fail = Attempt::Refused(DeployStep::Order, || PluginError::Provider(409));
    let s = state(vec![
        fail.clone(),
        Attempt::UnknownCreate,
        fail,
        Attempt::Success,
    ]);
    let c = daughter_chain(facts());
    let first = daughter_module(s.clone(), target(1), Some(TENANT));
    step(&first, &c).await;
    c.acknowledge();
    step(&first, &c).await;
    tokio::time::advance(RETRY).await;
    step(&first, &c).await;
    assert_eq!(tda2(&c).len(), 1);
    drop(first);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    c.prime_live.store(false, Ordering::Relaxed);
    for _ in 0..5 {
        step(&m, &c).await;
        c.acknowledge();
        tokio::time::advance(RETRY).await;
    }
    let answers = tda2(&c);
    assert!(
        matches!(&answers.last().unwrap().0.body, AnswerBody::Failure{code,..} if code=="repeat_provider_refused_409"),
        "{:?}",
        answers.iter().map(|a| &a.0.body).collect::<Vec<_>>()
    );
    assert_eq!(s.lock().unwrap().plans.len(), 3);
    assert_eq!(
        answers
            .iter()
            .filter(
                |a| matches!(&a.0.body,AnswerBody::Failure{code,..} if code.starts_with("repeat_"))
            )
            .count(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn d4_paid_seconds_and_late_purchase() {
    let s = state(vec![Attempt::TransportCreate, Attempt::Success]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = daughter_chain(facts());
    c.snapshot.lock().unwrap().block_time = 617;
    if let BuyerOrder::Pending {
        paid_at, seconds, ..
    } = &mut c.snapshot.lock().unwrap().daughters[0].buyer
    {
        *paid_at = 17;
        *seconds = 600;
    }
    step(&m, &c).await;
    assert!(tda2(&c).is_empty());
    c.snapshot.lock().unwrap().block_time += 1;
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    c.prime_live.store(false, Ordering::Relaxed);
    step(&m, &c).await;
    assert!(
        matches!(&tda2(&c)[0].0.body, AnswerBody::Failure{code,..} if code=="order_time_exceeded")
    );
    c.acknowledge();
    step(&m, &c).await;
    let label = crate::orders::order_label(&order_contract(), 1);
    s.lock()
        .unwrap()
        .labelled
        .entry(label)
        .or_default()
        .machine_ids
        .push("777".into());
    for _ in 0..2 {
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
    }
    assert_eq!(deletions(&s), ["delete-machine:777"]);
    assert_eq!(tda2(&c).len(), 1);
    assert_eq!(s.lock().unwrap().plans.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn d4_wrong_host_twice() {
    let s = state(vec![Attempt::Success; 4]);
    let t = target(1);
    t.wrong_hosts.store(3, Ordering::Relaxed);
    let m = daughter_module(s.clone(), t, Some(TENANT));
    let c = daughter_chain(facts());
    step(&m, &c).await;
    assert!(
        matches!(&tda2(&c)[0].0.body,AnswerBody::Failure{code,..} if code=="repeat_policy_rejected")
    );
    assert_eq!(s.lock().unwrap().plans.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn d4_delivery_wins_even_with_a_pending_buyer_and_an_expired_clock() {
    let (s, _, m, c) = delivered().await;
    let sent = c.sent.lock().unwrap().len();
    {
        let mut view = c.snapshot.lock().unwrap();
        view.block_time += HOUR.as_secs() * 24;
        view.daughters[0].buyer = facts().buyer;
    }
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), sent);
    assert!(deletions(&s).is_empty());
}

/// Market D4: a curable failure keeps the server for the next attempt, even after restart.
#[tokio::test(start_paused = true)]
async fn a_sandbox_is_delivered_after_four_curable_failures() {
    for restart in [false, true] {
        let id = (!restart).then_some("123");
        let first = Attempt::Fail(DeployStep::Order, id, None);
        let other = Attempt::Fail(DeployStep::Start, id, None);
        let mut attempts = vec![first.clone(), other.clone(), first, other];
        attempts.push(Attempt::SuccessOn("123"));
        let s = state(attempts);
        let t = target(1);
        let mut m = daughter_module(s.clone(), t.clone(), Some(TENANT));
        let c = daughter_chain(facts());
        for attempt in 1..=4 {
            step(&m, &c).await;
            assert_eq!(c.sent.lock().unwrap().len(), attempt);
            assert!(matches!(
                &tda2(&c)[attempt - 1].0.body,
                AnswerBody::Failure { code, .. } if code == "provider_refused_409"
            ));
            c.acknowledge();
            step(&m, &c).await;
            tokio::time::advance(Duration::from_secs(attempt as u64) - Duration::from_millis(1))
                .await;
            step(&m, &c).await;
            assert_eq!(c.sent.lock().unwrap().len(), attempt);
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        if restart {
            m = daughter_module(s.clone(), t, Some(TENANT));
            c.prime_live.store(false, Ordering::Relaxed);
            step(&m, &c).await;
            tokio::time::advance(Duration::from_secs(4)).await;
            step(&m, &c).await;
            assert!(matches!(
                &tda2(&c)[4].0.body,
                AnswerBody::Failure { code, .. } if code == "restarted"
            ));
            c.acknowledge();
        }
        step(&m, &c).await;
        assert_eq!(s.lock().unwrap().plans.len(), 5);
        assert!(matches!(
            tda2(&c).last().unwrap().0.body,
            AnswerBody::Success { .. }
        ));
        assert!(deletions(&s).is_empty());
    }
}

/// Security Protocol S6: "On a definitive provider refusal leaving cleanup outstanding, sign
/// outcome 1; retain debt"; only an answer to the deletion that refuses it is definitive.
#[tokio::test(start_paused = true)]
async fn a_refused_cleanup_signs_outcome_1_once_and_stays_due() {
    for status in [422, 404, 408, 429, 503] {
        let s = state(vec![]);
        let label = crate::orders::order_label(&order_contract(), 1);
        {
            let mut s = s.lock().unwrap();
            s.labelled.insert(
                label.clone(),
                ConsoleResources {
                    machine_ids: vec!["777".into()],
                    image_ids: vec!["778".into()],
                },
            );
            s.fail_deletes = true;
            s.deletion_status = Some(status);
        }
        let m = daughter_module(s.clone(), target(1), Some(TENANT));
        let mut f = facts();
        f.delete = Some([0; 32]);
        f.retired = true;
        let c = daughter_chain(f);
        let outcomes = || {
            let sent = c.sent.lock().unwrap();
            let outcome = |s: &DeployAnswer| answer::decode_disposal(&s.answer).unwrap().outcome;
            sent.iter().map(outcome).collect::<Vec<_>>()
        };
        for round in 1..=3 {
            step(&m, &c).await;
            assert_eq!(
                deletions(&s).len(),
                2 * round,
                "HTTP {status}: the debt stays due"
            );
            tokio::time::advance(RETRY).await;
        }
        let refused = if status == 422 { vec![1] } else { vec![] };
        assert_eq!(outcomes(), refused, "HTTP {status}");
        s.lock().unwrap().fail_deletes = false;
        step(&m, &c).await;
        assert_eq!(outcomes(), [refused, vec![2]].concat(), "HTTP {status}");
    }
}

/// S6: outcome 1 names a refusal of the cleanup that it answers, not one of an earlier cleanup.
#[tokio::test(start_paused = true)]
async fn a_refusal_before_the_release_request_signs_no_outcome_1() {
    let (s, _, m, c) = delivered().await;
    let sent = c.sent.lock().unwrap().len();
    s.lock().unwrap().fail_deletes = true;
    s.lock().unwrap().deletion_status = Some(422);
    c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Closed;
    step(&m, &c).await;
    assert_eq!(deletions(&s).len(), 2, "refused");
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    s.lock().unwrap().fail_find = true;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(deletions(&s).len(), 2, "no deletion was asked for");
    assert_eq!(c.sent.lock().unwrap().len(), sent, "no answer");
    s.lock().unwrap().fail_find = false;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let last = c.sent.lock().unwrap().last().unwrap().answer.clone();
    assert_eq!(answer::decode_disposal(&last).unwrap().outcome, 1);
}

/// T §22.6 "Leftovers", "Deletion result": a machine that the console refuses and does not delete
/// is still due for deletion, so the next attempt orders a new one, also after a restart; only the
/// old one is deleted after the delivery. A debt that names the delivered machine itself ends with
/// the delivery, before the chain has its answer.
#[tokio::test(start_paused = true)]
async fn a_machine_due_for_deletion_is_never_delivered_and_then_deleted() {
    for (due, restarted) in [("779", false), ("779", true), ("123", false), ("123", true)] {
        let case = format!("{due} {restarted}");
        let refused = Attempt::Fail(DeployStep::Order, Some(due), None);
        let s = state(vec![refused, Attempt::SuccessOn("123")]);
        s.lock().unwrap().refuse_reuse = true;
        s.lock().unwrap().fail_deletes = true;
        let t = target(1);
        let mut m = daughter_module(s.clone(), t.clone(), Some(TENANT));
        let c = daughter_chain(facts());
        step(&m, &c).await;
        c.acknowledge();
        step(&m, &c).await;
        if restarted {
            m = daughter_module(s.clone(), t, Some(TENANT));
            c.prime_live.store(false, Ordering::Relaxed);
            step(&m, &c).await;
        }
        for _ in 0..2 {
            tokio::time::advance(RETRY).await;
            c.acknowledge();
            step(&m, &c).await;
        }
        let plans = s.lock().unwrap().plans.clone();
        assert_eq!(plans.len(), 2, "{case}");
        assert!(plans[1].get("server_id").is_none(), "{case}");
        let (answer, _) = tda2(&c).pop().unwrap();
        assert!(
            matches!(&answer.body, AnswerBody::Success { machine_id, .. } if machine_id == "123"),
            "{case}"
        );
        let debts: Vec<_> = answer
            .delete_failures
            .iter()
            .map(|f| f.resource_id.as_str())
            .collect();
        let old = if due == "123" { vec![] } else { vec![due] };
        assert_eq!(debts, old, "{case}");
        // The view has no result of this answer yet.
        s.lock().unwrap().fail_deletes = false;
        let before = deletions(&s).len();
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        let asked: Vec<_> = old
            .iter()
            .map(|id| format!("delete-machine:{id}"))
            .collect();
        assert_eq!(deletions(&s)[before..], asked, "{case}");
        c.acknowledge();
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(deletions(&s)[before..], asked, "{case}: recorded");
    }
}

/// T §22.6 "Deletion result": debts of a wrong host that name the machine and the image which the same
/// attempt then delivers end with the delivery.
#[tokio::test(start_paused = true)]
async fn a_delivery_ends_the_debts_that_name_its_machine_and_image() {
    let s = state(vec![Attempt::SuccessOn("123"), Attempt::SuccessOn("123")]);
    s.lock().unwrap().fail_deletes = true;
    let t = target(1);
    t.wrong_hosts.store(1, Ordering::Relaxed);
    let m = daughter_module(s.clone(), t, Some(TENANT));
    let c = daughter_chain(facts());
    step(&m, &c).await;
    let asked = deletions(&s);
    assert_eq!(asked, ["delete-machine:123", "delete-image:456"]);
    let (answer, _) = tda2(&c).pop().unwrap();
    assert!(matches!(&answer.body, AnswerBody::Success { .. }));
    assert!(answer.delete_failures.is_empty());
    s.lock().unwrap().fail_deletes = false;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(deletions(&s), asked);
}

/// Market D5, T §22.6, Security Protocol S6: a failed deletion stays due and keeps no other machine
/// or image of the ended order without its deletion. Outcome 1 follows only a definitive refusal:
/// an image that a machine left by a passing failure may still use proves none.
#[tokio::test(start_paused = true)]
async fn a_failed_deletion_holds_back_no_other_resource_of_the_order() {
    let kept: [(&[_], bool); 6] = [
        (&[("777", 422)], true),
        (&[("777", 503)], false),
        (&[("778", 422)], true),
        (&[("777", 503), ("778", 422)], false),
        (&[("777", 422), ("778", 503)], true),
        (&[("777", 503), ("779", 422)], true),
    ];
    let listings = [["777", "779"], ["779", "777"]];
    let cases = kept.into_iter().flat_map(|k| listings.map(|l| (k, l)));
    for (((kept, refused), machines), disposal) in
        cases.flat_map(|case| [false, true].map(|disposal| (case, disposal)))
    {
        let case = format!("{kept:?} {machines:?} {disposal}");
        let s = state(vec![]);
        let label = crate::orders::order_label(&order_contract(), 1);
        {
            let mut s = s.lock().unwrap();
            let resources = ConsoleResources {
                machine_ids: machines.map(Into::into).into(),
                image_ids: vec!["778".into()],
            };
            s.labelled.insert(label.clone(), resources);
            s.kept = kept.iter().copied().collect();
        }
        let m = daughter_module(s.clone(), target(1), Some(TENANT));
        let mut f = facts();
        f.buyer = BuyerOrder::Closed;
        f.delete = disposal.then_some([0; 32]);
        let c = daughter_chain(f);
        let outcomes = || {
            let sent = c.sent.lock().unwrap();
            let outcome = |s: &DeployAnswer| answer::decode_disposal(&s.answer).unwrap().outcome;
            sent.iter().map(outcome).collect::<Vec<_>>()
        };
        for _ in 0..3 {
            step(&m, &c).await;
            tokio::time::advance(RETRY).await;
        }
        let mut left: Vec<_> = {
            let s = s.lock().unwrap();
            let left = &s.labelled[&label];
            left.machine_ids
                .iter()
                .chain(&left.image_ids)
                .cloned()
                .collect()
        };
        left.sort();
        let expected: Vec<_> = kept.iter().map(|(id, _)| *id).collect();
        assert_eq!(left, expected, "{case}");
        // Each deleted resource was asked for once and each failed one again in every pass.
        assert_eq!(
            deletions(&s).len(),
            3 - kept.len() + 3 * kept.len(),
            "{case}"
        );
        let one = if disposal && refused { vec![1] } else { vec![] };
        assert_eq!(outcomes(), one, "{case}");
        s.lock().unwrap().kept.clear();
        step(&m, &c).await;
        assert!(
            s.lock().unwrap().labelled[&label].machine_ids.is_empty(),
            "{case}"
        );
        let absent = if disposal { vec![0] } else { vec![] };
        assert_eq!(outcomes(), [one, absent].concat(), "{case}");
    }
}

/// T section 22.7, Security Protocol S6: whatever the history of the attempts lacks, the console
/// shows what an order left: an interrupted attempt, a possible one of an earlier process, one
/// without a recorded answer and one whose release retired before its answer.
#[tokio::test(start_paused = true)]
async fn an_unfinished_history_is_settled_by_the_console() {
    let cases = ["interrupted", "earlier process", "gap", "unrecorded"];
    for case in cases.into_iter().chain(["conflicting"]) {
        let (s, t) = (state(vec![]), target(1));
        let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
        let c = Arc::new(daughter_chain(facts()));
        match case {
            "interrupted" => {
                s.lock().unwrap().attempts.push_back(Attempt::Panic);
                step(&m, &c).await;
                c.acknowledge();
            }
            "gap" => {
                let refused = Attempt::Fail(DeployStep::Request, None, None);
                s.lock().unwrap().attempts = [refused.clone(), refused].into();
                step(&m, &c).await;
                c.acknowledge();
                step(&m, &c).await;
                tokio::time::advance(RETRY).await;
                step(&m, &c).await;
                c.acknowledge();
                c.snapshot.lock().unwrap().results.remove(0);
            }
            "unrecorded" => {
                s.lock().unwrap().attempts.push_back(Attempt::Success);
                let view = c.clone();
                *t.on_boot.lock().unwrap() = Some(Box::new(move || {
                    view.snapshot.lock().unwrap().daughters[0].retired = true;
                }));
                step(&m, &c).await;
                assert!(c.sent.lock().unwrap().is_empty());
            }
            // Two accepted successes of the same attempt.
            "conflicting" => {
                s.lock().unwrap().attempts.push_back(Attempt::Success);
                step(&m, &c).await;
                c.acknowledge();
                let results = &mut c.snapshot.lock().unwrap().results;
                let mut other = results[0].clone();
                other.machine_id_sha256 = Sha256::digest(b"999").into();
                other.answer_sha256[0] ^= 1;
                results.push(other);
            }
            _ => c.prime_live.store(false, Ordering::Relaxed),
        }
        {
            let mut view = c.snapshot.lock().unwrap();
            view.daughters[0].buyer = BuyerOrder::Closed;
            view.daughters[0].delete = Some([0; 32]);
        }
        let sent = c.sent.lock().unwrap().len();
        for _ in 0..4 {
            step(&m, &c).await;
            tokio::time::advance(HOUR).await;
        }
        let label = crate::orders::order_label(&order_contract(), 1);
        let left = s.lock().unwrap().labelled.get(&label).cloned();
        assert!(left.is_none_or(|left| left.machine_ids.is_empty() && left.image_ids.is_empty()));
        step(&m, &c).await;
        let answers = c.sent.lock().unwrap();
        assert_eq!(answers.len(), sent + 1, "{case}");
        let disposal = answer::decode_disposal(&answers[sent].answer).unwrap();
        let expected = if case == "unrecorded" { 2 } else { 0 };
        assert_eq!(disposal.outcome, expected, "{case}");
    }
}

/// Security Protocol S6: the provider's answer to a deletion is no absence. The disposal is signed
/// only when a later listing shows nothing of the order.
/// T §22, "Deployment order": "For a daughter it selects and checks the packaged artifact for that
/// release": of the packaged miner and three daughters the console gets the ordered bytes only.
#[tokio::test(start_paused = true)]
async fn the_console_gets_the_artifact_of_the_ordered_daughter_release() {
    let s = state(vec![Attempt::Success]);
    let mut m = daughter_module(s.clone(), target(1), Some(TENANT));
    let daughters = &mut Arc::get_mut(&mut m).unwrap().daughters;
    let policy = daughters[&daughter_release()].1.clone();
    for id in [[0; 32], [0xff; 32]] {
        let image = b"MZ\0another daughter UKI".to_vec();
        daughters.insert(id, (image, policy.clone()));
    }
    let c = daughter_chain(facts());
    step(&m, &c).await;
    assert!(matches!(&tda2(&c)[0].0.body, AnswerBody::Success { .. }));
    assert_eq!(s.lock().unwrap().given_images, [daughter_release()]);
}

/// Daughter console scope: "A missing or mismatched identity or incomplete scope leaves recovery
/// pending without certification of absence. A rotated credential can qualify again for the same
/// tenant."
#[tokio::test(start_paused = true)]
async fn a_requested_deletion_is_certified_only_with_a_session_of_the_same_tenant() {
    let (s, _, m, c) = delivered().await;
    let sent = c.sent.lock().unwrap().len();
    {
        let mut view = c.snapshot.lock().unwrap();
        let f = &mut view.daughters[0];
        f.delete = f.recorded;
    }
    for tenant in [Some([0x99; 32]), None] {
        install(&m, TOKEN.as_bytes(), tenant);
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
        assert_eq!(c.sent.lock().unwrap().len(), sent);
        assert!(deletions(&s).is_empty());
    }
    install(&m, TOKEN.as_bytes(), Some(TENANT));
    step(&m, &c).await;
    let answers = c.sent.lock().unwrap().clone();
    assert_eq!(answers.len(), sent + 1);
    let disposal = answer::decode_disposal(&answers[sent].answer).unwrap();
    assert_eq!(disposal.outcome, 0);
}

/// TDD1: "Bind the signing module's serving generation verified at the finalized cleanup
/// checkpoint": a serving successor cleans up an order bought from an earlier module release.
#[tokio::test(start_paused = true)]
async fn a_disposal_names_the_release_and_generation_of_the_signing_module() {
    let s = state(vec![]);
    let m = daughter_module(s, target(1), Some(TENANT));
    let mut f = facts();
    f.order.module_release_id = [0x72; 32];
    f.order.module_generation = GENERATION - 1;
    f.buyer = BuyerOrder::Closed;
    f.delete = Some([0; 32]);
    let c = daughter_chain(f);
    step(&m, &c).await;
    let sent = c.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let disposal = answer::decode_disposal(&sent[0].answer).unwrap();
    assert_eq!(
        (disposal.module_release_id, disposal.module_generation),
        (MODULE_RELEASE, GENERATION)
    );
}

#[tokio::test(start_paused = true)]
async fn an_accepted_deletion_signs_no_disposal_while_the_resource_is_listed() {
    let s = state(vec![]);
    let label = crate::orders::order_label(&order_contract(), 1);
    {
        let mut s = s.lock().unwrap();
        let resources = ConsoleResources {
            machine_ids: vec!["777".into()],
            image_ids: vec![],
        };
        s.labelled.insert(label.clone(), resources);
        s.lingers = true;
    }
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let mut f = facts();
    f.buyer = BuyerOrder::Closed;
    f.delete = Some([0; 32]);
    let c = daughter_chain(f);
    for _ in 0..3 {
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
    }
    assert_eq!(deletions(&s), ["delete-machine:777"; 3]);
    assert!(c.sent.lock().unwrap().is_empty());
    s.lock().unwrap().lingers = false;
    step(&m, &c).await;
    let sent = c.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(answer::decode_disposal(&sent[0].answer).unwrap().outcome, 0);
}

/// S6: test builds: a refused deletion of an image that the pinned machine may still run is not
/// definitive.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_refusal_at_the_pinned_machine_signs_no_outcome_1() {
    let (s, t) = (state(vec![]), target(1));
    let label = crate::orders::order_label(&order_contract(), 1);
    s.lock().unwrap().labelled.insert(
        label,
        ConsoleResources {
            machine_ids: vec!["123".into()],
            image_ids: vec!["778".into()],
        },
    );
    s.lock().unwrap().fail_deletes = true;
    s.lock().unwrap().deletion_status = Some(422);
    let m = pinned(&s, &t);
    let mut f = facts();
    f.delete = Some([0; 32]);
    let c = daughter_chain(f);
    step(&m, &c).await;
    assert_eq!(deletions(&s), ["delete-image:778"]);
    assert!(c.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn recorded_success_needs_no_provider_history_for_cleanup() {
    for disposal in [false, true] {
        let (s, t, _, c) = delivered().await;
        let m = daughter_module(s.clone(), t, Some(TENANT));
        c.prime_live.store(false, Ordering::Relaxed);
        {
            let mut view = c.snapshot.lock().unwrap();
            let facts = &mut view.daughters[0];
            facts.buyer = BuyerOrder::Closed;
            // S6: outcome 2 is only for an undelivered order, also when the release retired since.
            facts.retired = disposal;
            facts.delete = facts.recorded.filter(|_| disposal);
        }
        let sent = c.sent.lock().unwrap().len();
        step(&m, &c).await;
        assert_eq!(deletions(&s), ["delete-machine:123", "delete-image:456"]);
        let sent_after = c.sent.lock().unwrap();
        assert_eq!(sent_after.len(), sent + usize::from(disposal));
        if disposal {
            assert_eq!(
                answer::decode_disposal(&sent_after[sent].answer)
                    .unwrap()
                    .outcome,
                0
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_delete_requires_a_later_absence_read() {
    let (s, _, m, c) = delivered().await;
    s.lock().unwrap().lose_delete_response = true;
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    let sent = c.sent.lock().unwrap().len();
    step(&m, &c).await;
    assert_eq!(deletions(&s), ["delete-machine:123", "delete-image:456"]);
    assert_eq!(c.sent.lock().unwrap().len(), sent);
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    // S6: the image without an answer is confirmed absent by its ID, not by the listing alone.
    let calls = ["delete-machine:123", "delete-image:456", "delete-image:456"];
    assert_eq!(deletions(&s), calls);
    let sent = c.sent.lock().unwrap();
    assert_eq!(
        answer::decode_disposal(&sent.last().unwrap().answer)
            .unwrap()
            .outcome,
        0
    );
}

async fn late_create_survives_a_later_success(restart: bool) -> Vec<String> {
    let s = state(vec![Attempt::UnknownCreate, Attempt::Success]);
    let t = target(1);
    let mut m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    let c = daughter_chain(facts());
    step(&m, &c).await;
    c.acknowledge();
    step(&m, &c).await;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let original = c.sent.lock().unwrap().last().unwrap().answer.clone();
    let (answer, _) = answer::decode_daughter(&original).unwrap();
    assert_eq!(answer.attempt, 1);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
    c.acknowledge();
    {
        let mut view = c.snapshot.lock().unwrap();
        let f = &mut view.daughters[0];
        f.recorded = Some(Sha256::digest(&original).into());
        f.delivery = Some(original);
        f.buyer = BuyerOrder::Closed;
    }
    if restart {
        m = daughter_module(s.clone(), t, Some(TENANT));
        c.prime_live.store(false, Ordering::Relaxed);
    }
    let label = crate::orders::order_label(&order_contract(), 1);
    s.lock()
        .unwrap()
        .labelled
        .get_mut(&label)
        .unwrap()
        .machine_ids
        .push("777".into());
    step(&m, &c).await;
    deletions(&s)
}

#[tokio::test(start_paused = true)]
async fn sandbox_regression_late_create_before_success() {
    assert_eq!(
        late_create_survives_a_later_success(false).await,
        [
            "delete-machine:123",
            "delete-machine:777",
            "delete-image:456"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn sandbox_regression_late_create_before_success_after_restart() {
    assert_eq!(
        late_create_survives_a_later_success(true).await,
        [
            "delete-machine:123",
            "delete-machine:777",
            "delete-image:456"
        ]
    );
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn sandbox_regression_released_order_needs_r2_cleanup_facts() {
    let (s, t) = (state(vec![Attempt::Success]), target(1));
    let m = on_network(daughter_module(s.clone(), t.clone(), Some(TENANT)));
    let (s, _, m, c) = delivered_by(s, t, m).await;
    let calls = s.lock().unwrap().calls.len();
    {
        let mut view = c.snapshot.lock().unwrap();
        view.undisposed.insert(1, true);
        view.daughters.clear();
    }
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().calls.len(), calls);
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn sandbox_regression_released_order_rejects_rotated_wrong_tenant() {
    let (s, t) = (state(vec![Attempt::Success]), target(1));
    let m = on_network(daughter_module(s.clone(), t.clone(), Some(TENANT)));
    let (s, _, m, c) = delivered_by(s, t, m).await;
    let calls = s.lock().unwrap().calls.len();
    c.snapshot.lock().unwrap().undisposed.insert(1, true);
    c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Closed;
    install(&m, TOKEN.as_bytes(), Some([0x99; 32]));
    step(&m, &c).await;
    assert_eq!(
        s.lock().unwrap().calls.len(),
        calls,
        "wrong tenant with current facts"
    );

    let facts = std::mem::take(&mut c.snapshot.lock().unwrap().daughters);
    step(&m, &c).await;
    assert_eq!(
        s.lock().unwrap().calls.len(),
        calls,
        "wrong tenant without current facts"
    );

    c.snapshot.lock().unwrap().daughters = facts;
    let token = b"rotated dummy credential";
    s.lock().unwrap().expected_token = Some(token.to_vec());
    install(&m, token, Some(TENANT));
    step(&m, &c).await;
    assert_eq!(deletions(&s), ["delete-machine:123", "delete-image:456"]);
}

/// Test builds (`deploy/nitro/README.md`): a buyer order that became ACTIVE late keeps the
/// pinned machine only until the interval ends, not until its paid end.
#[cfg(feature = "test-certificates")]
async fn late_buyer_delivery_moves_on_at_the_interval(restart: bool) {
    use crate::orders::MACHINE_INTERVAL;
    let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
    let m = pinned(&s, &t);
    let (s, t, mut m, c) = delivered_by(s, t, m).await;
    if restart {
        m = pinned(&s, &t);
        c.prime_live.store(false, Ordering::Relaxed);
        step(&m, &c).await;
    }
    push_second(&c, &t);
    tokio::time::advance(MACHINE_INTERVAL - Duration::from_secs(1)).await;
    {
        let mut view = c.snapshot.lock().unwrap();
        view.block_time += MACHINE_INTERVAL.as_secs() - 1;
        let ends_at = view.block_time + 600;
        view.daughters[0].buyer = BuyerOrder::Active { ends_at };
    }
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1, "before 30 minutes");
    tokio::time::advance(Duration::from_secs(1)).await;
    c.snapshot.lock().unwrap().block_time += 1;
    step(&m, &c).await;
    assert_eq!(
        s.lock().unwrap().plans.len(),
        2,
        "buyer still ACTIVE at 30 minutes"
    );
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn sandbox_regression_late_lease_delivery() {
    late_buyer_delivery_moves_on_at_the_interval(false).await;
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn sandbox_regression_late_lease_delivery_after_restart() {
    late_buyer_delivery_moves_on_at_the_interval(true).await;
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn sandbox_regression_success_while_buyer_pending() {
    use crate::orders::MACHINE_INTERVAL;
    let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
    let m = pinned(&s, &t);
    let (s, t, m, c) = delivered_by(s, t, m).await;
    push_second(&c, &t);
    tokio::time::advance(MACHINE_INTERVAL - Duration::from_secs(1)).await;
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1, "before 30 minutes");
    tokio::time::advance(Duration::from_secs(1)).await;
    step(&m, &c).await;
    assert_eq!(
        s.lock().unwrap().plans.len(),
        2,
        "buyer may still accept delivery at 30 minutes"
    );
}

/// Test builds (`deploy/nitro/README.md`): a pending buyer order whose undelivered disposition
/// R7 has yet to complete keeps the pinned machine only until its disposal is signed.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn sandbox_regression_pending_buyer_does_not_wait_for_r7() {
    let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
    let m = pinned(&s, &t);
    let (s, t, m, c) = delivered_by(s, t, m).await;
    {
        let mut view = c.snapshot.lock().unwrap();
        let f = &mut view.daughters[0];
        f.recorded = None;
        f.delivery = None;
        f.delete = Some([0; 32]);
    }
    push_second(&c, &t);
    step(&m, &c).await;
    assert!(c.sent.lock().unwrap()[1].answer.starts_with(b"TDD1"));
    // The signed disposal frees the machine; nothing waits for R7.
    let (answer, _) = answer::decode_daughter(&c.sent.lock().unwrap()[2].answer).unwrap();
    assert_eq!(answer.order, 2);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
    assert_eq!(s.lock().unwrap().plans.len(), 2);
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn sandbox_regression_paid_term_can_exceed_attempt_interval() {
    let (s, t) = (state(vec![Attempt::Success]), target(1));
    let m = pinned(&s, &t);
    let c = daughter_chain(with_term(31 * 60));
    step(&m, &c).await;
    let sent = tda2(&c);
    assert_eq!(sent.len(), 1);
    assert!(matches!(sent[0].0.body, AnswerBody::Success { .. }));
}

/// Market D5: the paid end has no chain event; the worker wakes for it by the chain's time.
#[tokio::test(start_paused = true)]
async fn the_paid_end_wakes_the_worker() {
    let (s, _, m, c) = delivered().await;
    let c = Arc::new(c);
    let ends_at = {
        let mut view = c.snapshot.lock().unwrap();
        let ends_at = view.block_time + 600;
        view.daughters[0].buyer = BuyerOrder::Active { ends_at };
        ends_at
    };
    let task = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
    tokio::time::sleep(Duration::from_secs(599)).await;
    assert!(deletions(&s).is_empty());
    c.snapshot.lock().unwrap().block_time = ends_at;
    tokio::time::sleep(Duration::from_secs(2)).await;
    task.abort();
    assert_eq!(deletions(&s), ["delete-machine:123", "delete-image:456"]);
}

#[cfg(feature = "test-certificates")]
fn on_network(m: Arc<Deployment>) -> Arc<Deployment> {
    m.on_network.store(true, Ordering::Relaxed);
    m
}

/// The module on a network whose provider pins the existing machine 123, which has no image yet.
#[cfg(feature = "test-certificates")]
fn pinned(s: &Arc<Mutex<State>>, t: &Arc<DaughterTarget>) -> Arc<Deployment> {
    s.lock().unwrap().stored_images.get_or_insert_default();
    let mut m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    let provider = Arc::get_mut(&mut m).unwrap().providers.get_mut("dummy");
    provider.unwrap().profile.params = json!({"plan":{"server_id":123}});
    on_network(m)
}

/// A further daughter order for the same machine.
#[cfg(feature = "test-certificates")]
fn push_daughter(c: &Chain, t: &DaughterTarget, number: u64) {
    let mut next = facts();
    next.order.order = number;
    let mut view = c.snapshot.lock().unwrap();
    view.orders.push(DeployOrder {
        order: number,
        ..daughter_event()
    });
    view.daughters.push(next);
    view.undisposed.insert(number, false);
    t.order.store(number, Ordering::Relaxed);
}

/// A second daughter order for the same machine.
#[cfg(feature = "test-certificates")]
fn push_second(c: &Chain, t: &DaughterTarget) {
    push_daughter(c, t, 2);
}

/// Records the last answer of order `number`, a success, as its R7 delivery and sets its
/// buyer order.
#[cfg(feature = "test-certificates")]
fn record(c: &Chain, number: u64, buyer: BuyerOrder) {
    c.acknowledge();
    let original = tda2_bytes(c, number);
    let (answer, _) = answer::decode_daughter(&original).unwrap();
    assert!(
        matches!(answer.body, AnswerBody::Success { .. }),
        "order {number}: {:?}",
        answer.body
    );
    let mut view = c.snapshot.lock().unwrap();
    let mut daughters = view.daughters.iter_mut();
    let f = daughters.find(|f| f.order.order == number).unwrap();
    f.recorded = Some(Sha256::digest(&original).into());
    f.delivery = Some(original);
    f.buyer = buyer;
}

/// Lets the interval pass; the module follows the chain meanwhile.
#[cfg(feature = "test-certificates")]
async fn pass_interval(m: &Deployment, c: &Chain) {
    use crate::orders::MACHINE_INTERVAL;
    tokio::time::advance(RETRY).await;
    step(m, c).await;
    c.acknowledge();
    tokio::time::advance(MACHINE_INTERVAL - RETRY).await;
}

/// The calls that change the console.
#[cfg(feature = "test-certificates")]
fn mutations(s: &Mutex<State>) -> Vec<String> {
    let calls = s.lock().unwrap().calls.clone();
    let reads = ["find:", "inspect:", "reuse:"];
    let mutates = |call: &String| !reads.iter().any(|read| call.starts_with(read));
    calls.into_iter().filter(mutates).collect()
}

/// Test builds (FR-07): within `MACHINE_INTERVAL` the next order waits without a console change while
/// the earlier rental is ACTIVE, also in a module that has just started. The end of the rental (D5)
/// or its R7 release frees the machine once the console confirms the absence of that daughter; its
/// ordering wallet may ask for the signed disposal while the next order runs.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_pinned_machine_waits_for_the_release_of_the_earlier_daughter() {
    use crate::orders::MACHINE_INTERVAL;
    for (restarted, deleted, released) in [
        (false, false, true),
        (true, false, true),
        (false, true, true),
        (false, false, false),
        (true, false, false),
    ] {
        let (s, t) = (state(vec![Attempt::Success, Attempt::Success]), target(1));
        let m = pinned(&s, &t);
        let (s, t, mut m, c) = delivered_by(s, t, m).await;
        c.snapshot.lock().unwrap().daughters[0].buyer = ACTIVE;
        // The existing machine was once bought for order 1 and keeps that name.
        let label = crate::orders::order_label(&order_contract(), 1);
        if let Some(found) = s.lock().unwrap().labelled.get_mut(&label) {
            found.machine_ids = vec!["123".into()];
        }
        let before = mutations(&s);
        push_second(&c, &t);
        let restart = || {
            c.prime_live.store(false, Ordering::Relaxed);
            pinned(&s, &t)
        };
        if restarted {
            m = restart();
        }
        // The retry below reaches the end of the interval between two attempts of one process;
        // after a restart the release frees the machine long before the interval ends.
        let wait = (MACHINE_INTERVAL - RETRY) / if restarted { 8 } else { 4 };
        for _ in 0..4 {
            step(&m, &c).await;
            c.acknowledge();
            assert_eq!(mutations(&s), before, "restarted {restarted}");
            tokio::time::advance(wait).await;
        }
        // D3: only a module that found the order open at its start answers it, `restarted`.
        let answers = tda2(&c);
        assert_eq!(answers.len(), if restarted { 2 } else { 1 });
        if restarted {
            let (answer, _) = &answers[1];
            assert_eq!(answer.order, 2);
            assert!(
                matches!(&answer.body, AnswerBody::Failure { code, .. } if code == "restarted")
            );
        }

        // The ordering wallet may ask for the deletion before the machine is free.
        let ask = || {
            let f = &mut c.snapshot.lock().unwrap().daughters[0];
            f.delete = f.recorded;
        };
        let last = || c.sent.lock().unwrap().last().unwrap().answer.clone();
        let signed = || {
            let disposal = answer::decode_disposal(&last()).unwrap();
            assert_eq!((disposal.order, disposal.outcome), (1, 0));
            assert_eq!(
                disposal.machine_id_sha256,
                <[u8; 32]>::from(Sha256::digest(b"123"))
            );
        };
        c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Closed;
        if released {
            c.snapshot.lock().unwrap().undisposed.insert(1, true);
        }
        if deleted {
            ask();
        }
        // A stop that the console refuses holds up no one: the next order installs its own image.
        s.lock().unwrap().stop_fails = true;
        step(&m, &c).await;
        assert_eq!(mutations(&s)[before.len()..], ["stop:123", "deploy"]);
        assert_eq!(s.lock().unwrap().plans, vec![json!({"server_id":123}); 2]);
        let (answer, _) = tda2(&c).pop().unwrap();
        assert_eq!(answer.order, 2);
        assert!(matches!(answer.body, AnswerBody::Success { .. }));
        s.lock().unwrap().stop_fails = false;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(
            mutations(&s)[before.len()..],
            ["stop:123", "deploy", "delete-image:image-0"]
        );
        if deleted {
            signed();
        }

        // The later disposal of order 1 is signed and leaves the machine of order 2 alone.
        let running = mutations(&s);
        if !deleted {
            c.acknowledge();
            if restarted {
                m = restart();
            }
            step(&m, &c).await;
            assert_eq!(mutations(&s), running);
            ask();
            step(&m, &c).await;
            signed();
        }
        // S6: a restarted module has the absence of order 1's image confirmed by its ID again.
        let again = restarted.then(|| "delete-image:image-0".to_owned());
        let expected: Vec<_> = running.into_iter().chain(again).collect();
        assert_eq!(mutations(&s), expected);
        let s = s.lock().unwrap();
        assert_eq!(s.stored_images.as_deref().unwrap(), ["image-1"]);
        assert!(!s.detached);
    }
}

/// Order 2 takes the machine at the end of the interval, here also order 1's paid end, even
/// without an R7 release.
#[cfg(feature = "test-certificates")]
async fn replaced(restarted: bool) -> (Arc<Mutex<State>>, Arc<Deployment>, Chain) {
    use crate::orders::MACHINE_INTERVAL;
    let (s, t) = (state(vec![Attempt::Success; 3]), target(1));
    let m = pinned(&s, &t);
    let (s, t, mut m, c) = delivered_by(s, t, m).await;
    let ends_at = {
        let mut view = c.snapshot.lock().unwrap();
        let ends_at = view.block_time + MACHINE_INTERVAL.as_secs();
        view.daughters[0].buyer = BuyerOrder::Active { ends_at };
        ends_at
    };
    // The existing machine was once bought for order 1 and keeps that name.
    let label = crate::orders::order_label(&order_contract(), 1);
    s.lock()
        .unwrap()
        .labelled
        .get_mut(&label)
        .unwrap()
        .machine_ids = vec!["123".into()];
    push_second(&c, &t);
    if restarted {
        m = pinned(&s, &t);
        c.prime_live.store(false, Ordering::Relaxed);
    }
    for wait in [Duration::ZERO, MACHINE_INTERVAL - Duration::from_secs(1)] {
        tokio::time::advance(wait).await;
        c.snapshot.lock().unwrap().block_time += wait.as_secs();
        step(&m, &c).await;
        c.acknowledge();
        assert_eq!(mutations(&s), ["deploy"], "restarted {restarted}");
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    c.snapshot.lock().unwrap().block_time = ends_at;
    step(&m, &c).await;
    c.acknowledge();
    assert_eq!(
        s.lock().unwrap().plans,
        vec![json!({"server_id":123}); 2],
        "restarted {restarted}"
    );
    let (answer, _) = tda2(&c).pop().unwrap();
    assert_eq!(answer.order, 2);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
    (s, m, c)
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_unreleased_daughter_keeps_the_pinned_machine_until_the_interval() {
    replaced(false).await;
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn after_a_restart_an_unreleased_daughter_keeps_the_pinned_machine_until_the_interval() {
    replaced(true).await;
}

/// Test builds: with a plan that orders machines the interval does not end the wait for an
/// unreleased daughter: the next order would buy a second machine.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_unreleased_daughter_on_an_ordered_machine_lets_no_second_one_be_bought() {
    use crate::orders::MACHINE_INTERVAL;
    let (s, t) = (state(vec![Attempt::Success]), target(1));
    let m = on_network(daughter_module(s.clone(), t.clone(), Some(TENANT)));
    let (s, t, m, c) = delivered_by(s, t, m).await;
    push_second(&c, &t);
    for _ in 0..3 {
        tokio::time::advance(MACHINE_INTERVAL).await;
        step(&m, &c).await;
        assert_eq!(mutations(&s), ["deploy"]);
    }
}

/// Test builds: an order that ended without a delivery leaves the machine to the waiting one at once.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn the_end_of_an_order_wakes_the_waiting_one() {
    let (s, t) = (
        state(vec![Attempt::UnknownCreate, Attempt::Success]),
        target(1),
    );
    let m = pinned(&s, &t);
    let c = Arc::new(daughter_chain(facts()));
    step(&m, &c).await;
    c.acknowledge();
    c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Closed;
    push_second(&c, &t);
    let task = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
    tokio::time::sleep(Duration::from_secs(10)).await;
    let plans = s.lock().unwrap().plans.len();
    task.abort();
    assert_eq!(plans, 2);
}

/// Test builds: the release and the signed disposal of a replaced daughter delete only its own
/// image: the machine, the image and the orders of the next daughter stay as they are.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn the_cleanup_of_a_replaced_daughter_leaves_the_next_one_alone() {
    for (restarted, released) in [(false, true), (false, false), (true, true), (true, false)] {
        let (s, m, c) = replaced(restarted).await;
        // The reused machine can keep its old order label across the next
        // delivery. Keep its ID visible even if the console stopped listing it.
        let label = crate::orders::order_label(&order_contract(), 1);
        {
            let mut console = s.lock().unwrap();
            let recovered = console.labelled.entry(label).or_default();
            recovered.machine_ids = vec!["123".into()];
        }
        let before = mutations(&s);
        let sent = c.sent.lock().unwrap().len();
        if released {
            c.snapshot.lock().unwrap().undisposed.insert(1, true);
            step(&m, &c).await;
            assert_eq!(c.sent.lock().unwrap().len(), sent);
            assert_eq!(mutations(&s), before);
        }
        {
            let f = &mut c.snapshot.lock().unwrap().daughters[0];
            f.delete = f.recorded;
        }
        for _ in 0..3 {
            step(&m, &c).await;
            tokio::time::advance(RETRY).await;
        }
        let answers = c.sent.lock().unwrap().clone();
        assert_eq!(answers.len(), sent + 1);
        let disposal = answer::decode_disposal(&answers[sent].answer).unwrap();
        assert_eq!((disposal.order, disposal.outcome), (1, 0));
        assert_eq!(mutations(&s), before);
        let s = s.lock().unwrap();
        assert_eq!(s.stored_images.as_deref().unwrap(), ["image-1"]);
        assert!(!s.detached);
    }
}

/// Test builds: a later daughter cleans only its own image after it ends. The prior
/// order's image was cleaned before the machine was reused.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn consecutive_ended_daughters_leave_no_images() {
    for disposed in [false, true] {
        let (s, m, c) = replaced(false).await;
        {
            let original = tda2_bytes(&c, 2);
            let mut view = c.snapshot.lock().unwrap();
            let f = &mut view.daughters[1];
            f.recorded = Some(Sha256::digest(&original).into());
            f.delivery = Some(original);
            f.delete = f.recorded.filter(|_| disposed);
            f.buyer = BuyerOrder::Closed;
            view.undisposed.insert(2, true);
        }
        step(&m, &c).await;
        let s = s.lock().unwrap();
        assert!(s.stored_images.as_deref().unwrap().is_empty());
        assert!(!s.calls.iter().any(|c| c.starts_with("delete-machine")));
    }
}

/// The signed answer that the module sent last for `order`.
#[cfg(feature = "test-certificates")]
fn tda2_bytes(c: &Chain, order: u64) -> Vec<u8> {
    let sent = c.sent.lock().unwrap();
    let of_order = |bytes: &&Vec<u8>| {
        answer::decode_daughter(bytes).is_ok_and(|(answer, _)| answer.order == order)
    };
    let mut answers = sent.iter().rev().map(|sent| &sent.answer);
    answers.find(of_order).unwrap().clone()
}

/// Test builds (`deploy/nitro/README.md`): the next order takes the pinned machine
/// `MACHINE_INTERVAL` after the attempt that delivered on it began, or after the start of a
/// restarted module, whatever the earlier rental's state and paid end. The end of the window
/// deletes, stops and answers nothing of the earlier rental.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn the_pinned_machine_moves_on_at_the_interval_whatever_the_rental() {
    use crate::orders::MACHINE_INTERVAL;
    for active in [false, true] {
        for restarted in [false, true] {
            let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
            let m = pinned(&s, &t);
            let (s, t, mut m, c) = delivered_by(s, t, m).await;
            if active {
                c.snapshot.lock().unwrap().daughters[0].buyer = ACTIVE;
            }
            if restarted {
                m = pinned(&s, &t);
                c.prime_live.store(false, Ordering::Relaxed);
                step(&m, &c).await;
            }
            push_second(&c, &t);
            for wait in [Duration::ZERO, MACHINE_INTERVAL - Duration::from_secs(1)] {
                tokio::time::advance(wait).await;
                step(&m, &c).await;
                c.acknowledge();
                assert_eq!(mutations(&s), ["deploy"], "{active} {restarted}");
            }
            tokio::time::advance(Duration::from_secs(1)).await;
            step(&m, &c).await;
            c.acknowledge();
            assert_eq!(
                s.lock().unwrap().plans,
                vec![json!({"server_id":123}); 2],
                "{active} {restarted}"
            );
            let calls = mutations(&s);
            assert!(
                !calls
                    .iter()
                    .any(|call| call.starts_with("delete-machine") || call.starts_with("stop:")),
                "{calls:?}"
            );
            let answers = tda2(&c);
            assert_eq!(answers.len(), 2, "{active} {restarted}");
            assert_eq!(answers[0].0.order, 1);
            assert_eq!(answers[1].0.order, 2);
            assert!(matches!(answers[1].0.body, AnswerBody::Success { .. }));
        }
    }
}

/// Test builds, owner decision of 2026-12-21: the installation of a daughter counts in its
/// interval, unlike a miner's.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn the_installation_of_a_daughter_counts_in_its_interval() {
    use crate::orders::MACHINE_INTERVAL;
    const INSTALLATION: Duration = Duration::from_secs(4 * 60);
    let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
    s.lock().unwrap().deployment_delay = Some(INSTALLATION);
    let m = pinned(&s, &t);
    let began = tokio::time::Instant::now();
    let (s, t, m, c) = delivered_by(s, t, m).await;
    assert_eq!(began.elapsed(), INSTALLATION);
    push_second(&c, &t);
    for (wait, plans) in [
        (MACHINE_INTERVAL - INSTALLATION - Duration::from_secs(1), 1),
        (Duration::from_secs(1), 2),
    ] {
        tokio::time::advance(wait).await;
        step(&m, &c).await;
        assert_eq!(s.lock().unwrap().plans.len(), plans, "{wait:?}");
    }
    let (answer, _) = tda2(&c).pop().unwrap();
    assert_eq!(answer.order, 2);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
}

/// Test builds: order 1's first attempt is refused, its next one delivers and its rental ends at
/// once. Then order 2 arrives.
#[cfg(feature = "test-certificates")]
async fn ended_after_failure(m: &Deployment, t: &DaughterTarget) -> Chain {
    use crate::orders::MACHINE_INTERVAL;
    let c = daughter_chain(facts());
    step(m, &c).await;
    c.acknowledge();
    let success = |c: &Chain| {
        let sent = c.sent.lock().unwrap();
        let mut answers = sent.iter().map(|a| a.answer.clone());
        answers.find(|bytes| {
            let (a, _) = answer::decode_daughter(bytes).unwrap();
            a.order == 1 && matches!(a.body, AnswerBody::Success { .. })
        })
    };
    for _ in 0..4 {
        if success(&c).is_some() {
            break;
        }
        tokio::time::advance(MACHINE_INTERVAL).await;
        step(m, &c).await;
        c.acknowledge();
    }
    let failed = c.snapshot.lock().unwrap().results[0].code.clone();
    assert_eq!(failed, "provider_refused_409");
    let original = success(&c).expect("a delivery after the failure");
    {
        let mut view = c.snapshot.lock().unwrap();
        let now = view.block_time;
        let f = &mut view.daughters[0];
        f.recorded = Some(Sha256::digest(&original).into());
        f.delivery = Some(original);
        f.buyer = BuyerOrder::Active { ends_at: now };
    }
    push_second(&c, t);
    c
}

/// Test builds: a rental that ended after an earlier failed attempt hands the pinned machine over
/// at once: it is stopped and the ended order's image deleted before the next order, whose guest
/// and image nothing touches later. The pinned machine is never deleted.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_delivery_after_a_failed_attempt_hands_over_the_pinned_machine() {
    let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("456"));
    let (s, t) = (
        state(vec![failed, Attempt::Success, Attempt::Success]),
        target(1),
    );
    let m = pinned(&s, &t);
    let c = ended_after_failure(&m, &t).await;
    step(&m, &c).await;
    c.acknowledge();
    let (answer, _) = tda2(&c).pop().unwrap();
    assert_eq!(answer.order, 2);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
    for _ in 0..HOUR.as_secs() / RETRY.as_secs() + 1 {
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        c.acknowledge();
    }
    assert_eq!(
        mutations(&s),
        [
            "deploy",
            "delete-image:456",
            "deploy",
            "stop:123",
            "delete-image:image-1",
            "deploy"
        ]
    );
    let s = s.lock().unwrap();
    assert_eq!(s.plans[2], json!({"server_id":123}));
    assert_eq!(s.stored_images.as_deref().unwrap(), ["image-0", "image-2"]);
}

/// Test builds: on a plan that orders machines, the next order buys its machine as soon as the
/// listing of the ended order is empty; without a request of R7 no TDD1 follows.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_ended_daughter_after_a_failed_attempt_frees_an_ordering_plan() {
    let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("456"));
    let (s, t) = (
        state(vec![failed, Attempt::Success, Attempt::Success]),
        target(1),
    );
    let m = on_network(daughter_module(s.clone(), t.clone(), Some(TENANT)));
    let c = ended_after_failure(&m, &t).await;
    step(&m, &c).await;
    let plans = s.lock().unwrap().plans.len();
    assert_eq!(plans, 3, "{:?}", mutations(&s));
    let (answer, _) = tda2(&c).pop().unwrap();
    assert_eq!(answer.order, 2);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
    let sent = c.sent.lock().unwrap().clone();
    assert!(!sent.iter().any(|sent| sent.answer.starts_with(b"TDD1")));
}

/// Leaves order 1 as a miner order, whose attempt on a pinned machine ends with the interval.
#[cfg(feature = "test-certificates")]
fn as_miner(c: &Chain) {
    let mut view = c.snapshot.lock().unwrap();
    view.orders = vec![order(1)];
    view.daughters.clear();
    view.undisposed.clear();
}

/// Test builds: a miner's attempt on the pinned existing machine that ends with
/// `provider_timeout` asks no deletion of that machine, which the provider refuses: such a
/// deletion debt would come again after every pause while the order stays open.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_timed_out_attempt_never_deletes_the_pinned_machine() {
    let (s, t) = (
        state(vec![Attempt::Hang("123"), Attempt::Hang("123")]),
        target(1),
    );
    let m = pinned(&s, &t);
    let c = daughter_chain(facts());
    as_miner(&c);
    s.lock().unwrap().fail_deletes = true;
    for _ in 0..2 {
        step(&m, &c).await;
        c.acknowledge();
        tokio::time::advance(RETRY).await;
    }
    let timed_out = c.snapshot.lock().unwrap().results[0].code.clone();
    assert_eq!(timed_out, "provider_timeout");
    let calls = mutations(&s);
    assert!(
        !calls.iter().any(|call| call == "delete-machine:123"),
        "{calls:?}"
    );
}

/// Test builds: an ordinary failure and a host that the policy does not admit ask no deletion
/// of the pinned existing machine either, and no answer names it as a deletion debt.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_failed_attempt_never_deletes_the_pinned_machine() {
    let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("456"));
    for (attempt, wrong_hosts, code) in [
        (failed, 0, "provider_refused_409"),
        (Attempt::Success, usize::MAX, "policy_rejected"),
    ] {
        let (s, t) = (state(vec![attempt; 12]), target(1));
        t.wrong_hosts.store(wrong_hosts, Ordering::Relaxed);
        let m = pinned(&s, &t);
        let c = daughter_chain(facts());
        for _ in 0..2 {
            step(&m, &c).await;
            c.acknowledge();
            step(&m, &c).await;
            tokio::time::advance(crate::orders::MACHINE_INTERVAL).await;
            if wrong_hosts != 0 {
                break;
            }
        }
        let calls = mutations(&s);
        assert!(
            !calls.iter().any(|call| call == "delete-machine:123"),
            "{calls:?}"
        );
        let answers = tda2(&c);
        assert_eq!(answers.len(), if wrong_hosts == 0 { 2 } else { 1 });
        for (answer, _) in answers {
            assert!(
                matches!(&answer.body, AnswerBody::Failure { code: c, .. } if c == code || c == &format!("repeat_{code}"))
            );
            let debts = &answer.delete_failures;
            assert!(!debts.iter().any(|debt| debt.resource == Resource::Machine));
        }
    }
}

struct NeverAnswers;
#[async_trait]
impl MinerTransport for NeverAnswers {
    async fn attest(&self, _: SocketAddr, _: [u8; 32]) -> Result<MinerAttestation, String> {
        Err("no answer".into())
    }
    async fn daughter_boot(
        &self,
        _: SocketAddr,
        _: [u8; 32],
        _: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        Err("no answer".into())
    }
}

/// T 22.7: while a guest does not answer, a refused inspection of its machine fails the attempt
/// instead of being asked again without end; a machine that is gone has no guest any more.
#[tokio::test(start_paused = true)]
async fn a_refused_inspection_of_a_silent_guest_fails_the_attempt() {
    for (status, expected) in [(404, "guest_switched_off"), (422, "provider_refused_422")] {
        let (s, t) = (state(vec![Attempt::Success]), target(1));
        let mut m = daughter_module(s.clone(), t, Some(TENANT));
        Arc::get_mut(&mut m).unwrap().transport = Arc::new(NeverAnswers);
        s.lock().unwrap().inspect_status = Some(status);
        let c = daughter_chain(facts());
        tokio::time::timeout(HOUR * 24, step(&m, &c))
            .await
            .unwrap_or_else(|_| panic!("{status}: the attempt still waits for the guest"));
        let calls = s.lock().unwrap().calls.clone();
        let answers = tda2(&c);
        assert_eq!(answers.len(), 1, "{status}: {calls:?}");
        let (answer, _) = &answers[0];
        assert!(
            matches!(&answer.body, AnswerBody::Failure { code, step: Step::Certify, .. } if code == expected),
            "{status}: {:?}",
            answer.body
        );
    }
}

/// No guest answers until the console has a second deployment.
#[cfg(feature = "test-certificates")]
struct SilentFirst(Arc<Mutex<State>>, Arc<DaughterTarget>);
#[cfg(feature = "test-certificates")]
#[async_trait]
impl MinerTransport for SilentFirst {
    async fn attest(&self, _: SocketAddr, _: [u8; 32]) -> Result<MinerAttestation, String> {
        Err("no answer".into())
    }
    async fn daughter_boot(
        &self,
        address: SocketAddr,
        challenge: [u8; 32],
        key: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        if self.0.lock().unwrap().plans.len() < 2 {
            return Err("no answer".into());
        }
        self.1.daughter_boot(address, challenge, key).await
    }
}

/// Test builds (`deploy/nitro/README.md`): a guest that never answers, a daughter or a miner,
/// holds the pinned machine and the module's one worker only until the interval ends; the next
/// order then installs at once.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_silent_guest_releases_the_pinned_machine_at_the_interval() {
    use crate::orders::MACHINE_INTERVAL;
    for miner in [false, true] {
        let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
        let mut m = pinned(&s, &t);
        Arc::get_mut(&mut m).unwrap().transport = Arc::new(SilentFirst(s.clone(), t.clone()));
        let c = daughter_chain(facts());
        if miner {
            as_miner(&c);
        }
        push_second(&c, &t);
        let began = tokio::time::Instant::now();
        tokio::time::timeout(HOUR * 24, step(&m, &c))
            .await
            .unwrap_or_else(|_| panic!("miner {miner}: the worker still waits for the guest"));
        assert_eq!(began.elapsed(), MACHINE_INTERVAL);
        let sent = c.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 2, "miner {miner}");
        let silent = match miner {
            true => "provider_timeout",
            false => "guest_silent",
        };
        let first = match miner {
            true => answer::decode(&sent[0].answer).unwrap(),
            false => answer::decode_daughter(&sent[0].answer).unwrap().0,
        };
        assert_eq!(first.order, 1);
        assert!(
            matches!(&first.body, AnswerBody::Failure { code, step: Step::Certify, machine_id, image_id }
                if code == silent && machine_id == "123" && image_id == "image-0"),
            "{:?}",
            first.body
        );
        let (second, _) = answer::decode_daughter(&sent[1].answer).unwrap();
        assert_eq!(second.order, 2);
        assert!(matches!(second.body, AnswerBody::Success { .. }));
        let calls = mutations(&s);
        assert!(!calls.iter().any(|call| call.starts_with("delete-machine")));
    }
}

/// Test builds: an order whose attempts fail does not keep the others from the pinned machine.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn failing_orders_take_turns_on_the_pinned_machine() {
    let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("456"));
    let (s, t) = (
        state(
            (0..8)
                .map(|i| {
                    if i % 4 < 2 {
                        failed.clone()
                    } else {
                        Attempt::Refused(DeployStep::Start, || PluginError::Provider(405))
                    }
                })
                .collect(),
        ),
        target(1),
    );
    let m = pinned(&s, &t);
    let c = daughter_chain(facts());
    push_second(&c, &t);
    for _ in 0..4 {
        step(&m, &c).await;
        c.acknowledge();
        step(&m, &c).await;
        tokio::time::advance(crate::orders::MACHINE_INTERVAL).await;
    }
    let orders: Vec<_> = tda2(&c).iter().map(|(answer, _)| answer.order).collect();
    assert_eq!(orders, [1, 2, 1, 2, 1, 2, 1, 2]);
}

/// Test builds: a steady flow of new orders does not keep an order whose attempt failed from its
/// next attempt, and the order comes after those that already wait.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_failed_order_gets_its_next_turn_among_new_orders() {
    let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("456"));
    let (s, t) = (
        state(
            (0..5)
                .map(|i| {
                    if i % 4 < 2 {
                        failed.clone()
                    } else {
                        Attempt::Refused(DeployStep::Start, || PluginError::Provider(405))
                    }
                })
                .collect(),
        ),
        target(1),
    );
    s.lock().unwrap().each_attempt = Duration::from_secs(1);
    let m = pinned(&s, &t);
    let c = daughter_chain(facts());
    for number in 2..=6 {
        step(&m, &c).await;
        c.acknowledge();
        push_daughter(&c, &t, number);
        pass_interval(&m, &c).await;
    }
    let orders: Vec<_> = tda2(&c).iter().map(|(answer, _)| answer.order).collect();
    // Order 3 runs while order 1 waits two seconds for its third attempt.
    assert_eq!(orders[..7], [1, 2, 1, 2, 3, 1, 2]);
}

/// Test builds: an order that comes while the module's one worker is busy with earlier attempts
/// has its turn before their next ones.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_order_that_came_during_an_attempt_goes_before_the_next_ones() {
    let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("456"));
    let attempts = vec![failed.clone(), failed, Attempt::Success];
    let (s, t) = (state(attempts), target(1));
    s.lock().unwrap().deployment_delay = Some(RETRY * 2);
    let m = pinned(&s, &t);
    let c = daughter_chain(facts());
    push_second(&c, &t);
    tokio::join!(step(&m, &c), async {
        tokio::time::sleep(RETRY).await;
        push_daughter(&c, &t, 3);
    });
    c.acknowledge();
    step(&m, &c).await;
    let orders: Vec<_> = tda2(&c).iter().map(|(answer, _)| answer.order).collect();
    assert_eq!(orders[..3], [1, 2, 3]);
}

/// Test builds: a miner's attempt that the console refuses before its first change of the
/// machine, or whose own listing fails, takes no interval: the machine is due again after the
/// pause.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_attempt_without_a_change_takes_no_interval_of_the_pinned_machine() {
    let refused = Attempt::Fail(DeployStep::Request, None, None);
    let (s, t) = (state(vec![refused, Attempt::Success]), target(1));
    let m = pinned(&s, &t);
    let c = daughter_chain(facts());
    as_miner(&c);
    step(&m, &c).await;
    c.acknowledge();
    let plans = || s.lock().unwrap().plans.len();
    assert_eq!(plans(), 1);
    s.lock().unwrap().fail_find = true;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    s.lock().unwrap().fail_find = false;
    assert_eq!(plans(), 1);
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(plans(), 2);
}

/// Test builds: a stop that the console does not confirm keeps the server for as long as that
/// lasts, and the next order installs once it is confirmed.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_unconfirmed_stop_keeps_the_server_until_its_confirmation() {
    let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
    let m = pinned(&s, &t);
    let (s, t, m, c) = delivered_by(s, t, m).await;
    c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Closed;
    s.lock().unwrap().stop_hangs = true;
    push_second(&c, &t);
    tokio::join!(step(&m, &c), async {
        tokio::time::sleep(HOUR * 3).await;
        assert_eq!(mutations(&s), ["deploy", "stop:123"]);
        s.lock().unwrap().stop_hangs = false;
    });
    assert_eq!(
        mutations(&s),
        ["deploy", "stop:123", "delete-image:image-0", "deploy"]
    );
    let (answer, _) = tda2(&c).pop().unwrap();
    assert_eq!(answer.order, 2);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
}

/// Test builds: rentals that were handed over before their paid end leave no images behind a
/// later rental that its buyer closed early: also when its first attempt had an unknown result,
/// when R7 completed its deletion and after a restart.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_early_close_hides_no_image_of_an_older_rental() {
    for (unknown, deleted, restarted) in [
        (false, false, false),
        (false, true, true),
        (true, false, true),
    ] {
        let mut attempts = vec![Attempt::Success; 4];
        if unknown {
            attempts.insert(1, Attempt::UnknownCreate);
        }
        let (s, t) = (state(attempts), target(1));
        let mut m = pinned(&s, &t);
        let c = daughter_chain(facts());
        step(&m, &c).await;
        record(&c, 1, ACTIVE);
        pass_interval(&m, &c).await;
        push_second(&c, &t);
        if unknown {
            step(&m, &c).await;
            c.acknowledge();
            pass_interval(&m, &c).await;
        }
        step(&m, &c).await;
        record(&c, 2, BuyerOrder::Closed);
        pass_interval(&m, &c).await;
        let stored = || s.lock().unwrap().stored_images.clone().unwrap();
        assert_eq!(stored(), ["image-0"]);
        if deleted {
            let mut view = c.snapshot.lock().unwrap();
            view.daughters[1].deleted = true;
            view.undisposed.remove(&2);
        }
        if restarted {
            m = pinned(&s, &t);
            c.prime_live.store(false, Ordering::Relaxed);
            step(&m, &c).await;
            pass_interval(&m, &c).await;
        }
        for number in 3..=4 {
            push_daughter(&c, &t, number);
            step(&m, &c).await;
            record(&c, number, ACTIVE);
            pass_interval(&m, &c).await;
        }
        let first = if unknown { 3 } else { 2 };
        let last = [first, first + 1].map(|upload| format!("image-{upload}"));
        assert_eq!(stored(), last, "{unknown} {deleted} {restarted}");
    }
}

/// The three images that the account of the pinned machine keeps for its other uses: with the
/// image in use only one more fits.
#[cfg(feature = "test-certificates")]
const FOREIGN: [&str; 3] = ["foreign-a", "foreign-b", "foreign-c"];

/// The module on the pinned machine after order 1's first attempt found the console full.
#[cfg(feature = "test-certificates")]
async fn full_console() -> (
    Arc<Mutex<State>>,
    Arc<DaughterTarget>,
    Arc<Deployment>,
    Chain,
) {
    let (s, t) = (state(vec![Attempt::Success; 5]), target(1));
    s.lock().unwrap().stored_images = Some(vec!["full".into(); IMAGE_LIMIT]);
    let m = pinned(&s, &t);
    let c = daughter_chain(facts());
    step(&m, &c).await;
    c.acknowledge();
    step(&m, &c).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let (answer, _) = tda2(&c).pop().unwrap();
    assert!(matches!(
        answer.body,
        AnswerBody::Failure {
            step: Step::Upload,
            ..
        }
    ));
    s.lock().unwrap().stored_images = Some(FOREIGN.map(String::from).to_vec());
    (s, t, m, c)
}

/// Test builds: the image of an ended daughter whose cleanup still waits for a terminal
/// provider result (technical section 22.6) does not fill the console for the next orders.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_ended_daughter_without_a_terminal_result_leaves_room_for_the_next_images() {
    let (s, t, m, c) = full_console().await;
    for number in 1..=3 {
        if number > 1 {
            push_daughter(&c, &t, number);
        }
        step(&m, &c).await;
        let closed = number == 1;
        record(&c, number, if closed { BuyerOrder::Closed } else { ACTIVE });
        pass_interval(&m, &c).await;
    }
    let stored = s.lock().unwrap().stored_images.clone().unwrap();
    assert_eq!(stored[..3], FOREIGN);
    assert_eq!(stored[3..], ["image-2", "image-3"]);
}

/// Test builds: the image that the pinned machine still runs, here of an attempt whose failure the
/// chain does not have yet, keeps no older image of the module: the next order has room.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn the_image_in_use_keeps_no_older_image() {
    let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("image-1"));
    let attempts = vec![Attempt::Success, failed, Attempt::Success];
    let (s, t) = (state(attempts), target(1));
    s.lock().unwrap().stored_images = Some(FOREIGN.map(String::from).to_vec());
    let m = pinned(&s, &t);
    let c = daughter_chain(facts());
    step(&m, &c).await;
    record(&c, 1, ACTIVE);
    pass_interval(&m, &c).await;
    push_second(&c, &t);
    step(&m, &c).await;
    tokio::time::advance(crate::orders::MACHINE_INTERVAL).await;
    push_daughter(&c, &t, 3);
    step(&m, &c).await;
    let (answer, _) = tda2(&c).pop().unwrap();
    assert_eq!(answer.order, 3);
    assert!(
        matches!(answer.body, AnswerBody::Success { .. }),
        "{:?}",
        answer.body
    );
    let stored = s.lock().unwrap().stored_images.clone().unwrap();
    assert_eq!(stored[..3], FOREIGN);
    assert_eq!(stored[3..], ["image-1", "image-2"]);
}

/// Test builds: an order that succeeds only after a later one took its turn leaves no images
/// behind and hides none.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn deliveries_out_of_the_order_of_their_numbers_leave_no_images() {
    let (s, t, m, c) = full_console().await;
    push_second(&c, &t);
    for number in [2, 1, 3, 4] {
        if number > 2 {
            push_daughter(&c, &t, number);
        }
        t.order.store(number, Ordering::Relaxed);
        step(&m, &c).await;
        record(&c, number, ACTIVE);
        pass_interval(&m, &c).await;
    }
    let stored = s.lock().unwrap().stored_images.clone().unwrap();
    assert_eq!(stored[..3], FOREIGN);
    assert_eq!(stored[3..], ["image-4", "image-5"]);
}

/// The results of the sends that the network executed: all but the first `refused` ones.
#[cfg(feature = "test-certificates")]
fn acknowledge_from(c: &Chain, refused: usize) {
    c.acknowledge();
    c.snapshot.lock().unwrap().results.drain(..refused);
}

/// Test builds: a signed delivery that the network never executed is not sent once another order
/// has the machine. The order gets a failure under the same attempt number, stays open (D4) and is
/// installed again in its turn; after a restart the failure is the ordinary `restarted` one.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_unexecuted_delivery_ends_as_a_failure_once_the_machine_moved_on() {
    for restarted in [false, true] {
        let (s, t) = (state(vec![Attempt::Success; 3]), target(1));
        let mut m = pinned(&s, &t);
        let c = daughter_chain(facts());
        let refuse = || {
            *c.send_failure.lock().unwrap() = Some(crate::orders::SendFailure::NotExecuted(
                "MESSAGE_REJECTED".into(),
            ))
        };
        refuse();
        step(&m, &c).await;
        push_second(&c, &t);
        for _ in 0..3 {
            refuse();
            tokio::time::advance(crate::orders::MACHINE_INTERVAL / 3).await;
            step(&m, &c).await;
        }
        // The last of the four refused sends still had the machine; then order 2 took it.
        let orders = || -> Vec<_> { tda2(&c).iter().map(|(a, _)| a.order).collect() };
        assert_eq!(orders(), [1, 1, 1, 1, 2]);
        record(&c, 2, ACTIVE);
        acknowledge_from(&c, 4);
        if restarted {
            m = pinned(&s, &t);
            c.prime_live.store(false, Ordering::Relaxed);
        }
        t.order.store(1, Ordering::Relaxed);
        for _ in 0..4 {
            step(&m, &c).await;
            acknowledge_from(&c, 4);
            pass_interval(&m, &c).await;
            acknowledge_from(&c, 4);
        }
        assert_eq!(orders()[5..], [1, 1], "restarted {restarted}");
        let answers = tda2(&c);
        let ((failure, _), (success, _)) = (&answers[5], &answers[6]);
        let expected = match restarted {
            true => ("restarted", Step::Request, "", ""),
            false => ("provider_timeout", Step::Certify, "123", "image-0"),
        };
        assert_eq!((failure.attempt, success.attempt), (1, 2));
        assert!(
            matches!(&failure.body, AnswerBody::Failure { code, step, machine_id, image_id }
                if (code.as_str(), *step, machine_id.as_str(), image_id.as_str()) == expected),
            "{:?}",
            failure.body
        );
        assert!(
            matches!(&success.body, AnswerBody::Success { image_id, .. } if image_id == "image-2")
        );
        let calls = mutations(&s);
        assert!(!calls.iter().any(|call| call.starts_with("delete-machine")));
    }
}

/// Test builds: a recheck certified before the machine moved on is not sent after it (D2).
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_recheck_is_not_sent_once_the_machine_moved_on() {
    for moved_on in [false, true] {
        let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
        let m = pinned(&s, &t);
        let c = daughter_chain(facts());
        step(&m, &c).await;
        record(&c, 1, ACTIVE);
        pass_interval(&m, &c).await;
        step(&m, &c).await;
        let request = json!({"provider":"dummy","machine_id":"123"});
        let certified = crate::recheck(
            axum::extract::State(m.clone()),
            signed_recheck(&m, &request),
        );
        assert!(certified.await.is_ok());
        if moved_on {
            push_second(&c, &t);
            step(&m, &c).await;
        }
        m.send_rechecks(&c, &chain_inputs()).await;
        let rechecks = tda2(&c).iter().filter(|(_, d)| d.mode == 1).count();
        assert_eq!(rechecks, usize::from(!moved_on));
    }
}

/// Test builds (FR-07): an order without a delivery frees the machine at once, whether its last
/// attempt failed permanently, another seller delivered or its buyer closed it, also after a restart and
/// while R7 still withholds certification of unresolved provisioning.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_undelivered_daughter_frees_the_machine_at_once() {
    for (reached, restarted) in [(true, false), (true, true), (false, false), (false, true)] {
        let failed = Attempt::Fail(DeployStep::Start, Some("123"), Some("456"));
        let mut attempts = vec![Attempt::Success];
        if reached {
            attempts.insert(0, failed);
        }
        let (s, t) = (state(attempts), target(1));
        let mut m = pinned(&s, &t);
        let c = daughter_chain(facts());
        if !reached {
            c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Closed;
        }
        step(&m, &c).await;
        c.acknowledge();
        assert_eq!(s.lock().unwrap().plans.len(), usize::from(reached));
        // Another seller delivered the buyer order, or its customer cancelled it.
        c.snapshot.lock().unwrap().daughters[0].buyer = match reached {
            true => ACTIVE,
            false => BuyerOrder::Closed,
        };
        push_second(&c, &t);
        if restarted {
            m = pinned(&s, &t);
            c.prime_live.store(false, Ordering::Relaxed);
            // D3: the module answers the order that it found open at its start, `restarted`.
            step(&m, &c).await;
            c.acknowledge();
        }
        step(&m, &c).await;
        let plans = s.lock().unwrap().plans.len();
        assert_eq!(plans, usize::from(reached) + 1, "{reached} {restarted}");
        let (answer, _) = tda2(&c).pop().unwrap();
        assert_eq!(answer.order, 2);
        assert!(matches!(answer.body, AnswerBody::Success { .. }));
    }
}

/// Test builds: a daughter that was delivered on another machine does not hold the pinned one.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_daughter_of_another_machine_does_not_hold_the_pinned_one() {
    let (s, t) = (state(vec![Attempt::Success, Attempt::Success]), target(1));
    let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    let (s, t, _, c) = delivered_by(s, t, m).await;
    let other = Sha256::digest(b"999").into();
    c.snapshot.lock().unwrap().results[0].machine_id_sha256 = other;
    let m = pinned(&s, &t);
    step(&m, &c).await;
    push_second(&c, &t);
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans[1..], [json!({"server_id":123})]);
}

/// Test builds: the provider interval neither truncates a delivery nor changes its term.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_delivery_survives_provisioning_delay() {
    for (seconds, took) in [(1800, 0), (1800, 1), (600, 1200), (600, 1201), (1860, 0)] {
        let (s, t) = (state(vec![Attempt::Success]), target(1));
        s.lock().unwrap().deployment_delay = Some(Duration::from_secs(took));
        let m = pinned(&s, &t);
        let c = daughter_chain(with_term(seconds));
        step(&m, &c).await;
        let sent = tda2(&c);
        assert_eq!(sent.len(), 1, "{seconds} seconds after {took} seconds");
        assert!(matches!(sent[0].0.body, AnswerBody::Success { .. }));
    }
}

/// A signed delivery held by an unknown serving pair goes once that pair is proved again.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_held_delivery_waits_for_the_serving_pair() {
    for wait in [1200, 1201] {
        let (s, t) = (state(vec![Attempt::Success]), target(1));
        let m = pinned(&s, &t);
        let c = Arc::new(daughter_chain(facts()));
        let chain = c.clone();
        *t.on_boot.lock().unwrap() = Some(Box::new(move || {
            chain.snapshot.lock().unwrap().daughters[0].serving = None;
        }));
        step(&m, &c).await;
        assert!(c.sent.lock().unwrap().is_empty());
        c.snapshot.lock().unwrap().daughters[0].serving = Some((MODULE_RELEASE, GENERATION));
        tokio::time::advance(Duration::from_secs(wait)).await;
        step(&m, &c).await;
        let sent = tda2(&c);
        assert_eq!(sent.len(), 1);
        assert!(
            matches!(sent[0].0.body, AnswerBody::Success { .. }),
            "{wait}"
        );
    }
}

fn with_term(term: u64) -> Facts {
    let mut facts = facts();
    if let BuyerOrder::Pending { seconds, .. } = &mut facts.buyer {
        *seconds = term;
    }
    facts
}

/// Outside a test build on a network no term and no delivery time is limited (FR-07), except the
/// one-hour provider-response bound of T §22.6.
#[tokio::test(start_paused = true)]
async fn a_daughter_has_no_window_outside_a_test_network() {
    let s = state(vec![Attempt::Success]);
    s.lock().unwrap().deployment_delay = Some(HOUR - Duration::from_secs(1));
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = daughter_chain(with_term(1_000_000));
    step(&m, &c).await;
    assert!(matches!(tda2(&c)[0].0.body, AnswerBody::Success { .. }));
}

#[tokio::test(start_paused = true)]
async fn an_undelivered_disposal_confirms_absence_and_uses_outcome_2_only_after_retirement() {
    for (retired, fail_deletes) in [(false, false), (true, false), (true, true)] {
        // A successful attempt reached a durable provider result before R7 recorded delivery.
        let (s, _, m, c) = delivered().await;
        {
            let mut view = c.snapshot.lock().unwrap();
            let f = &mut view.daughters[0];
            f.recorded = None;
            f.delivery = None;
            f.retired = retired;
            f.delete = Some([0; 32]);
        }
        s.lock().unwrap().fail_deletes = fail_deletes;
        step(&m, &c).await;
        assert_eq!(s.lock().unwrap().plans.len(), 1);
        let sent = c.sent.lock().unwrap().clone();
        if fail_deletes {
            assert_eq!(sent.len(), 1);
            continue;
        }
        let d = answer::decode_disposal(&sent[1].answer).unwrap();
        assert_eq!(
            (
                d.delivery_answer_sha256,
                d.machine_id_sha256,
                d.image_id_sha256
            ),
            ([0; 32], [0; 32], [0; 32])
        );
        assert_eq!(d.outcome, if retired { 2 } else { 0 });
    }
}

/// Market D5: "Check effective retirement from the code contract before starting attempts or
/// sending fresh delivery under V12"; "Start or finish fresh daughter delivery only in the
/// serving generation fixed by R2". The certified delivery is sent only on a fresh read that
/// still proves both; an unknown read holds it, a retirement or another generation stops it.
#[tokio::test(start_paused = true)]
async fn a_fresh_delivery_is_sent_only_while_its_release_serves_unretired() {
    for case in 0..4 {
        let s = state(vec![Attempt::Success]);
        let t = target(1);
        let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
        let c = Arc::new(daughter_chain(facts()));
        let chain = c.clone();
        *t.on_boot.lock().unwrap() = Some(Box::new(move || {
            let mut view = chain.snapshot.lock().unwrap();
            let f = &mut view.daughters[0];
            match case {
                0 => f.retired = true,
                1 => f.serving = Some((MODULE_RELEASE, GENERATION + 1)),
                _ => f.serving = None,
            }
        }));
        step(&m, &c).await;
        assert_eq!(s.lock().unwrap().plans.len(), 1, "case {case}");
        assert!(c.sent.lock().unwrap().is_empty(), "case {case}");
        // Held while unknown; sent once the read proves the serving generation again, or
        // never after a retirement.
        if case >= 2 {
            let mut view = c.snapshot.lock().unwrap();
            let f = &mut view.daughters[0];
            f.serving = Some((MODULE_RELEASE, GENERATION));
            f.retired = case == 3;
        }
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        let sent = c.sent.lock().unwrap().clone();
        if case == 2 {
            assert_eq!(sent.len(), 1, "case {case}");
            let (answer, d) = answer::decode_daughter(&sent[0].answer).unwrap();
            assert!(matches!(answer.body, AnswerBody::Success { .. }));
            assert_eq!(d.boot_sha256, t.boot().sha256());
        } else {
            assert!(sent.is_empty(), "case {case}");
        }
        assert_eq!(s.lock().unwrap().plans.len(), 1, "case {case}");
    }
}

/// Technical section 22.2, wrong host, retained for a daughter (canon change C5.4: "Everything
/// after the plugin's `deploy` retains the checks of section 22.1 ... and the section 22.2
/// shutdown of that machine"): a daughter on a host the trust policy does not admit is stopped,
/// deleted with its image and replaced within the attempt; the order gets no answer for it.
#[tokio::test(start_paused = true)]
async fn a_daughter_on_a_wrong_host_is_replaced_within_the_attempt() {
    let s = state(vec![Attempt::SuccessOn("123"), Attempt::SuccessOn("123")]);
    let t = target(1);
    t.wrong_hosts.store(1, Ordering::Relaxed);
    let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    let c = daughter_chain(facts());
    step(&m, &c).await;
    let sent = tda2(&c);
    assert_eq!(sent.len(), 1);
    assert!(matches!(&sent[0].0.body, AnswerBody::Success { .. }));
    assert_eq!(sent[0].1.boot_sha256, t.boot().sha256());
    let state = s.lock().unwrap();
    assert_eq!(state.plans.len(), 2);
    let stop = position(&state, "stop:123");
    let deleted = position(&state, "delete-machine:123");
    let image = position(&state, "delete-image:456");
    let second = state.calls.iter().rposition(|c| c == "deploy").unwrap();
    assert!(stop < deleted && deleted < second && image < second);
}

fn relay_facts(mode: RelayMode, answer: &DeployAnswer) -> Facts {
    let mut f = facts();
    f.relay = Some(Relay {
        wallet_id: crate::tests::support::chain_inputs().module_id(),
        generation: 1,
        mode,
        answer: answer.answer.clone(),
        answer_sig: answer.answer_sig,
    });
    f
}

/// Market D5: "Relay a refused certification, recording or disposal notification through V12
/// while it is still required and permitted"; V12: the relay reuses the original `answer` and
/// `answer_sig` with the current `module_pubkey` and the `relay` field, after the module checked
/// the original signature, order, wallet and lineage; `certify` also needs the current K3
/// cutoffs and the original purchase generation, while a successor may still `record`.
#[tokio::test(start_paused = true)]
async fn a_refused_notification_is_relayed_unchanged_while_it_is_required() {
    // The original certified delivery, signed by an earlier module key.
    let s = state(vec![Attempt::Success]);
    let first = daughter_module(s, target(1), Some(TENANT));
    let c = daughter_chain(facts());
    step(&first, &c).await;
    let original = c.sent.lock().unwrap()[0].clone();
    // A retired daughter release certifies nothing more; its certified delivery is recorded.
    let same = Some((MODULE_RELEASE, GENERATION));
    let successor = Some((MODULE_RELEASE, GENERATION + 1));
    for (mode, serving, retired, relayed) in [
        (RelayMode::Certify, same, false, true),
        (RelayMode::Certify, successor, false, false),
        (RelayMode::Certify, same, true, false),
        (RelayMode::Record, successor, false, true),
        (RelayMode::Record, same, true, true),
    ] {
        let s = state(vec![]);
        let m = daughter_module(s.clone(), target(1), Some(TENANT));
        assert_ne!(m.core.signing_pubkey()[..], original.answer[4..36]);
        let mut f = relay_facts(mode, &original);
        f.serving = serving;
        f.retired = retired;
        // The original order already has its success summary.
        let c = daughter_chain(f);
        c.snapshot.lock().unwrap().results =
            vec![DeployResult::from_answer(&original, OPERATOR).unwrap()];
        step(&m, &c).await;
        let sent = c.sent.lock().unwrap().clone();
        assert!(s.lock().unwrap().plans.is_empty());
        if !relayed {
            assert!(sent.is_empty(), "{mode:?}");
            continue;
        }
        assert_eq!(sent, vec![expected_relay(&m, &original, mode)]);
        let fields: serde_json::Value = serde_json::from_str(&sent[0].fields()).unwrap();
        assert_eq!(fields["answer"], hex::encode(&original.answer));
        assert_eq!(fields["answer_sig"], hex::encode(original.answer_sig));
        assert_eq!(fields["relay"], mode.name());
        assert_eq!(fields["receipt_id"].as_str().unwrap().len(), 64);
        assert_eq!(fields["relay_sig"].as_str().unwrap().len(), 128);
        assert_eq!(fields.as_object().unwrap().len(), 5);
        // Silence never resends (D3); after a proved `not_active` refusal of its nonce, unchanged
        // at the D3 interval while required; not once the read no longer needs it.
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(c.sent.lock().unwrap().len(), 1);
        c.snapshot.lock().unwrap().answer_refusals = vec![(1, NOT_ACTIVE)];
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(c.sent.lock().unwrap().len(), 2);
        c.snapshot.lock().unwrap().daughters[0].relay = None;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(c.sent.lock().unwrap().len(), 2);
    }
    // A forged signature, another order's answer or a recorded delivery is never relayed.
    let mut forged = original.clone();
    forged.answer_sig[0] ^= 1;
    let mut other = relay_facts(RelayMode::Record, &original);
    other.order.provider = 4;
    let mut recorded = relay_facts(RelayMode::Record, &original);
    recorded.recorded = Some(Sha256::digest(&original.answer).into());
    for f in [
        relay_facts(RelayMode::Record, &forged),
        other,
        recorded,
        relay_facts(RelayMode::Dispose, &original),
    ] {
        let m = daughter_module(state(vec![]), target(1), Some(TENANT));
        let c = daughter_chain(f);
        c.snapshot.lock().unwrap().results =
            vec![DeployResult::from_answer(&original, OPERATOR).unwrap()];
        step(&m, &c).await;
        assert!(c.sent.lock().unwrap().iter().all(|a| a.relay.is_none()));
    }
}

/// V12 `dispose`: "for a proved original Nitro TDD1 outcome 0 or 2 whose R7 call refused", the
/// frozen R7 request unchanged; the original TDD1 is relayed without new console work.
#[tokio::test(start_paused = true)]
async fn a_refused_disposal_notification_is_relayed_for_the_frozen_request() {
    let (_, _, first, c) = delivered().await;
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    step(&first, &c).await;
    let tdd1 = c.sent.lock().unwrap().last().unwrap().clone();
    assert!(tdd1.answer.starts_with(b"TDD1"));
    for (delete, deleted, relayed) in [
        (Some(recorded), false, true),
        (Some([0; 32]), false, false),
        (Some(recorded), true, false),
    ] {
        let s = state(vec![]);
        let m = daughter_module(s.clone(), target(1), None);
        let mut f = c.snapshot.lock().unwrap().daughters[0].clone();
        f.delete = delete;
        f.deleted = deleted;
        f.relay = Some(Relay {
            wallet_id: crate::tests::support::chain_inputs().module_id(),
            generation: 1,
            mode: RelayMode::Dispose,
            answer: tdd1.answer.clone(),
            answer_sig: tdd1.answer_sig,
        });
        let view = daughter_chain(f);
        view.snapshot.lock().unwrap().results = c.snapshot.lock().unwrap().results.clone();
        step(&m, &view).await;
        let sent = view.sent.lock().unwrap().clone();
        if relayed {
            assert_eq!(sent, vec![expected_relay(&m, &tdd1, RelayMode::Dispose)]);
        } else {
            assert!(sent.is_empty());
        }
        assert!(s.lock().unwrap().calls.is_empty());
    }
}

/// V12: before the relay the module verifies "the same ... resource lineage"; the TDD1 of a
/// recorded delivery has the digests of exactly its machine and image.
#[tokio::test(start_paused = true)]
async fn a_disposal_of_other_resources_than_the_recorded_delivery_is_not_relayed() {
    let (_, _, first, c) = delivered().await;
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    step(&first, &c).await;
    let tdd1 = c.sent.lock().unwrap().last().unwrap().clone();
    let own = answer::decode_disposal(&tdd1.answer).unwrap();
    let other: [u8; 32] = Sha256::digest(b"999").into();
    for (machine, image, relayed) in [
        (own.machine_id_sha256, own.image_id_sha256, true),
        (other, own.image_id_sha256, false),
        (own.machine_id_sha256, other, false),
    ] {
        let disposal = answer::Disposal {
            machine_id_sha256: machine,
            image_id_sha256: image,
            ..own.clone()
        };
        let signed = signed_by(&first, answer::encode_disposal(&disposal).unwrap());
        let m = daughter_module(state(vec![]), target(1), None);
        let mut f = c.snapshot.lock().unwrap().daughters[0].clone();
        f.relay = Some(Relay {
            wallet_id: crate::tests::support::chain_inputs().module_id(),
            generation: 1,
            mode: RelayMode::Dispose,
            answer: signed.answer.clone(),
            answer_sig: signed.answer_sig,
        });
        let view = daughter_chain(f);
        view.snapshot.lock().unwrap().results = c.snapshot.lock().unwrap().results.clone();
        step(&m, &view).await;
        assert_eq!(view.sent.lock().unwrap().len(), usize::from(relayed));
    }
}

/// Market D3, V12: a lost disposal and a lost relay go again, the same, after each proof of the
/// chain that they never ran, and not without it.
#[tokio::test(start_paused = true)]
async fn a_lost_disposal_and_a_lost_relay_go_again_after_each_proof_that_they_never_ran() {
    for relayed in [false, true] {
        let (_, _, first, c) = delivered().await;
        let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
        c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
        let lose = |chain: &Chain, nonce| {
            *chain.send_failure.lock().unwrap() = Some(crate::orders::SendFailure::Unknown(
                "no native submission outcome".into(),
                Some(nonce),
            ))
        };
        let mut nonce = 1_000_000;
        if !relayed {
            lose(&c, nonce);
        }
        step(&first, &c).await;
        let tdd1 = c.sent.lock().unwrap().last().unwrap().clone();
        assert!(tdd1.answer.starts_with(b"TDD1"));
        let (m, view) = if relayed {
            let mut f = c.snapshot.lock().unwrap().daughters[0].clone();
            f.relay = Some(Relay {
                wallet_id: crate::tests::support::chain_inputs().module_id(),
                generation: 1,
                mode: RelayMode::Dispose,
                answer: tdd1.answer.clone(),
                answer_sig: tdd1.answer_sig,
            });
            let view = daughter_chain(f);
            view.snapshot.lock().unwrap().results = c.snapshot.lock().unwrap().results.clone();
            let m = daughter_module(state(vec![]), target(1), None);
            lose(&view, nonce);
            step(&m, &view).await;
            (m, view)
        } else {
            (first, c)
        };
        let sent = || view.sent.lock().unwrap().clone();
        let before = sent().len();
        for losses in 1..4 {
            let end = nonce / 1000 + crate::orders::INGRESS_LIFETIME_S;
            view.snapshot.lock().unwrap().block_time = end + 1;
            step(&m, &view).await;
            assert_eq!(sent().len(), before + losses - 1, "{relayed}: silence");
            view.never_ran.lock().unwrap().push(nonce);
            nonce += 1_000_000;
            lose(&view, nonce);
            step(&m, &view).await;
            let sent = sent();
            assert_eq!(sent.len(), before + losses, "{relayed}: once for each loss");
            assert_eq!(sent[before - 1], sent[before + losses - 1], "{relayed}");
        }
    }
}

/// Canon change C6.1, daughter console scope: "Before any console work on the order,
/// including ... use of a replacement session, the admitted plugin verifies ... the same
/// stable account or tenant ... Use that verified session for creation". A credential of
/// another tenant installed while the first machine certifies, or a session whose digest is
/// not yet stored with it, never orders the replacement after a wrong host.
#[tokio::test(start_paused = true)]
async fn a_wrong_host_replacement_never_uses_a_session_outside_the_tenant() {
    for tenant in [Some([0x7f; 32]), None] {
        let s = state(vec![Attempt::SuccessOn("123"), Attempt::SuccessOn("123")]);
        s.lock().unwrap().deploy_tokens = Some(vec![]);
        let t = target(1);
        t.wrong_hosts.store(1, Ordering::Relaxed);
        let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
        let c = daughter_chain(facts());
        let module = m.clone();
        *t.on_boot.lock().unwrap() = Some(Box::new(move || {
            install(&module, b"other-tenant-token", tenant);
        }));
        step(&m, &c).await;
        let tokens = s.lock().unwrap().deploy_tokens.clone().unwrap();
        assert_eq!(tokens, vec![TOKEN.as_bytes().to_vec()], "{tenant:?}");
        let sent = tda2(&c);
        assert_eq!(sent.len(), 1, "{tenant:?}");
        assert!(
            matches!(&sent[0].0.body, AnswerBody::Failure { .. }),
            "{tenant:?}"
        );
        assert_eq!(sent[0].1.boot_sha256, [0; 32]);
    }
}

/// Market D3 "Further unanswered sends use the same interval" and D1: a held daughter
/// success whose resend finds the K3 serving pair unknown is read again at the next interval,
/// not at once.
#[tokio::test(start_paused = true)]
async fn an_unknown_serving_pair_at_a_resend_waits_for_the_d3_interval() {
    let s = state(vec![Attempt::Success]);
    let t = target(1);
    let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    let c = Arc::new(daughter_chain(facts()));
    let chain = c.clone();
    *t.on_boot.lock().unwrap() = Some(Box::new(move || {
        chain.snapshot.lock().unwrap().daughters[0].serving = None;
    }));
    step(&m, &c).await;
    assert!(c.sent.lock().unwrap().is_empty(), "the success is held");
    tokio::time::advance(RETRY).await;
    let task = tokio::spawn(m.clone().run_orders(c.clone(), chain_inputs()));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let before = c.snapshot_count.load(Ordering::Relaxed);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let after = c.snapshot_count.load(Ordering::Relaxed);
    task.abort();
    assert_eq!(
        before, after,
        "the worker reads the chain without an event or deadline"
    );
}

/// "send TDD1 through `deploy_answer`" until R7 completes the deletion, unchanged: a TDD1
/// whose `not_active` refusal is proved is resent on the read of that refusal, with no timer
/// (D3), and no longer once R7 completed the deletion.
#[tokio::test(start_paused = true)]
async fn a_refused_tdd1_is_resent_on_the_read_of_its_refusal_until_r7_completes() {
    let (_, _, m, c) = delivered().await;
    let c = Arc::new(c);
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    step(&m, &c).await;
    let sent = c.sent.lock().unwrap().len();
    assert!(c.sent.lock().unwrap()[sent - 1].answer.starts_with(b"TDD1"));
    // Silence never resends (D3): only a proved `not_active` refusal of its nonce does.
    c.snapshot.lock().unwrap().answer_refusals = vec![(sent as u64, NOT_ACTIVE)];
    step(&m, &c).await;
    assert_eq!(
        c.sent.lock().unwrap().len(),
        sent + 1,
        "the refused TDD1 is resent"
    );
    let resend = c.sent.lock().unwrap().last().unwrap().clone();
    assert_eq!(resend, c.sent.lock().unwrap()[sent - 1]);
    // R7 completed the deletion: nothing more.
    c.snapshot.lock().unwrap().daughters[0].deleted = true;
    let count = c.sent.lock().unwrap().len();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), count);
}

/// GOSH Sandbox §2 "Before starting any new provisioning attempt ... verifying current
/// finalized facts ... cancelled, already-delivered ... covered orders cause no new provider
/// create" and C5.4 "Refuse to start a new provider create on invalid or unknown proof": the
/// wrong-host replacement creates no machine for an order that became ineligible or unknown.
#[tokio::test(start_paused = true)]
async fn a_wrong_host_replacement_needs_the_current_proof() {
    for buyer in [BuyerOrder::Closed, BuyerOrder::Unknown] {
        let s = state(vec![Attempt::SuccessOn("123"), Attempt::SuccessOn("123")]);
        let t = target(1);
        t.wrong_hosts.store(1, Ordering::Relaxed);
        let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
        let c = Arc::new(daughter_chain(facts()));
        let chain = c.clone();
        let changed = buyer.clone();
        *t.on_boot.lock().unwrap() = Some(Box::new(move || {
            chain.snapshot.lock().unwrap().daughters[0].buyer = changed;
        }));
        step(&m, &c).await;
        assert_eq!(s.lock().unwrap().plans.len(), 1, "{buyer:?}");
        assert!(tda2(&c)
            .iter()
            .all(|(a, _)| matches!(a.body, AnswerBody::Failure { .. })));
    }
}

/// C6.1 disposal: a delivered case needs the frozen request equal to the R7 recorded digest
/// and the original TDA2 hashing to it, and the TDD1 is signed only in the serving generation
/// of the module's own release; otherwise nothing is deleted or signed.
#[tokio::test(start_paused = true)]
async fn a_disposal_needs_the_recorded_original_and_the_own_serving_pair() {
    for case in 0..4 {
        let (s, _, m, c) = delivered().await;
        let sent = c.sent.lock().unwrap().len();
        {
            let mut view = c.snapshot.lock().unwrap();
            let f = &mut view.daughters[0];
            f.delete = f.recorded;
            match case {
                0 => f.delete = Some([0x0e; 32]),
                1 => f.delivery.as_mut().unwrap().push(0),
                2 => f.serving = None,
                _ => f.serving = Some(([0x72; 32], GENERATION)),
            }
        }
        step(&m, &c).await;
        assert_eq!(c.sent.lock().unwrap().len(), sent, "case {case}");
        let calls = s.lock().unwrap().calls.clone();
        assert!(
            !calls.iter().any(|call| call.starts_with("delete-")),
            "case {case}"
        );
    }
}

/// Technical section 22.2 for a daughter (C5.4): a measurement or release mismatch stops the
/// machine and fails the attempt with `measurement_mismatch`; the next attempt never reuses it.
#[tokio::test(start_paused = true)]
async fn a_daughter_measurement_mismatch_stops_the_machine_and_is_not_reused() {
    let s = state(vec![Attempt::SuccessOn("123"), Attempt::Success]);
    let mut other: Value =
        serde_json::from_slice(&synthetic::measurements(daughter_release())).unwrap();
    other["uki"][0]["measurement"] = json!("ab".repeat(48));
    let m = measured_daughter_module(
        s.clone(),
        target(1),
        Some(TENANT),
        serde_json::to_vec(&other).unwrap(),
    );
    let c = daughter_chain(facts());
    step(&m, &c).await;
    let sent = tda2(&c);
    assert!(
        matches!(&sent[0].0.body, AnswerBody::Failure { code, step: Step::Certify, .. }
        if code == "measurement_mismatch")
    );
    assert!(s.lock().unwrap().calls.contains(&"stop:123".to_owned()));
    c.acknowledge();
    step(&m, &c).await;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let plans = s.lock().unwrap().plans.clone();
    assert_eq!(plans.len(), 2);
    assert!(plans[1].get("server_id").is_none(), "{plans:?}");
}

/// A test signature of `bytes` by the module key of `m`.
fn signed_by(m: &Deployment, bytes: Vec<u8>) -> DeployAnswer {
    let inputs = chain_inputs();
    DeployAnswer {
        nitro_verifier: inputs.nitro_verifier,
        answer_sig: m.module_signature(
            &inputs,
            tee_market_api::module_identity::ANSWER,
            1,
            &Sha256::digest(&bytes).into(),
        ),
        answer: bytes,
        relay: None,
    }
}

/// Independently reconstruct the verifier's original receipt and V2 relay context.
fn expected_relay(module: &Deployment, original: &DeployAnswer, mode: RelayMode) -> DeployAnswer {
    use tee_market_api::module_identity;
    let inputs = chain_inputs();
    let digest = Sha256::digest(&original.answer);
    let id = Sha256::digest(module_identity::preimage(
        module_identity::ANSWER,
        &inputs.shared(),
        &inputs.module_id(),
        1,
        &digest.into(),
    ));
    let step = match mode {
        RelayMode::Certify => 0,
        RelayMode::Record => 1,
        RelayMode::Dispose => 2,
    };
    let context = [
        id.as_slice(),
        &[step],
        digest.as_slice(),
        &original.answer_sig,
    ]
    .concat();
    let signature = module.module_signature(
        &inputs,
        module_identity::RELAY,
        1,
        &Sha256::digest(context).into(),
    );
    DeployAnswer {
        relay: Some((mode.name(), id.into(), signature)),
        ..original.clone()
    }
}

/// V12 relay: "the exact original ... the same operator and immutable order, wallet, case and
/// resource lineage"; a certify or record relay carries a successful mode 0 TDA2 of the R2 order
/// contract, release and generation; a dispose relay an outcome 0 or 2 TDD1 of the frozen
/// request. Each validly signed original that differs in one of them is never relayed.
#[tokio::test(start_paused = true)]
async fn a_relay_needs_the_exact_original_of_this_order() {
    let s = state(vec![Attempt::Success]);
    let first = daughter_module(s, target(1), Some(TENANT));
    let c = daughter_chain(facts());
    step(&first, &c).await;
    let original = c.sent.lock().unwrap()[0].clone();
    let (answer, daughter) = answer::decode_daughter(&original.answer).unwrap();
    let tda2 = |a: &answer::Answer, d: &answer::Daughter| {
        signed_by(&first, answer::encode_daughter(a, d).unwrap())
    };
    let mut cases = Vec::new();
    for change in 0..8 {
        let (mut a, mut d) = (answer.clone(), daughter.clone());
        match change {
            0 => a.wallet = [0x3a; 64],
            1 => a.order = 2,
            2 => a.module_release_id = [0x72; 32],
            3 => d.order_contract[63] ^= 1,
            4 => d.release_id = [0xd9; 32],
            5 => d.generation += 1,
            6 => {
                d.mode = 1;
                d.original_answer_sha256 = [1; 32];
            }
            _ => {
                a.body = AnswerBody::Failure {
                    code: "provider_error".into(),
                    step: Step::Certify,
                    machine_id: String::new(),
                    image_id: String::new(),
                };
                d.boot_sha256 = [0; 32];
            }
        }
        cases.push((RelayMode::Record, tda2(&a, &d), None));
    }
    let o = facts().order;
    let disposal = answer::Disposal {
        module_pubkey: first.core.signing_pubkey(),
        module_release_id: MODULE_RELEASE,
        module_generation: GENERATION,
        order_contract: o.order_contract,
        ordering_wallet: o.ordering_wallet,
        order: o.order,
        provider: o.provider,
        daughter_release_id: o.release_id,
        delivery_answer_sha256: [0; 32],
        machine_id_sha256: [0; 32],
        image_id_sha256: [0; 32],
        outcome: 0,
    };
    let tdd1 = |d: &answer::Disposal| signed_by(&first, answer::encode_disposal(d).unwrap());
    for change in 0..7 {
        let mut d = disposal.clone();
        match change {
            0 => {}
            1 => d.outcome = 1,
            2 => d.order_contract[63] ^= 1,
            3 => d.ordering_wallet = [0x3a; 64],
            4 => d.order = 2,
            5 => d.provider = 4,
            _ => d.daughter_release_id = [0xd9; 32],
        }
        cases.push((RelayMode::Dispose, tdd1(&d), Some(change == 0)));
    }
    for (i, (mode, relayed, expected)) in cases.into_iter().enumerate() {
        let s = state(vec![]);
        let m = daughter_module(s.clone(), target(1), Some(TENANT));
        let mut f = relay_facts(mode, &relayed);
        if mode == RelayMode::Dispose {
            f.delete = Some([0; 32]);
        }
        let c = daughter_chain(f);
        c.snapshot.lock().unwrap().results =
            vec![DeployResult::from_answer(&original, OPERATOR).unwrap()];
        step(&m, &c).await;
        let relays = c
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.relay.is_some())
            .count();
        assert_eq!(relays, usize::from(expected == Some(true)), "case {i}");
    }
}

/// Daughter recheck (C6.1, C5.7): the provider of the original delivery and the console scope
/// of its R2 tenant on the active session; otherwise no certificate.
#[tokio::test(start_paused = true)]
async fn a_daughter_recheck_needs_its_provider_and_the_tenant_scope() {
    let (_, _, m, c) = delivered().await;
    let other = json!({"provider":"other","machine_id":"123"});
    assert!(
        crate::recheck(axum::extract::State(m.clone()), signed_recheck(&m, &other))
            .await
            .is_err_and(|e| e.code == "not_found")
    );
    for tenant in [Some([0x7f; 32]), None] {
        install(&m, TOKEN.as_bytes(), tenant);
        let request = json!({"provider":"dummy","machine_id":"123"});
        assert!(crate::recheck(
            axum::extract::State(m.clone()),
            signed_recheck(&m, &request)
        )
        .await
        .is_err_and(|e| e.code == "not_ready"));
    }
    let sent = c.sent.lock().unwrap().len();
    m.send_rechecks(&c, &chain_inputs()).await;
    assert_eq!(c.sent.lock().unwrap().len(), sent);
}

/// Market D5, "Check effective retirement ... before ... sending fresh delivery", on a read
/// that never goes behind the accepted event view (D1 "a later complete read holds no
/// fewer"): the module followed a read that retired the release while the machine
/// certified; an older read from a lagging node does not send the delivery.
#[tokio::test(start_paused = true)]
async fn a_fresh_read_older_than_the_accepted_view_sends_no_delivery() {
    let s = state(vec![Attempt::Success]);
    let m = measured_daughter_module(
        s.clone(),
        target(1),
        Some(TENANT),
        synthetic::measurements(daughter_release()),
    );
    let c = Arc::new(daughter_chain(facts()));
    c.snapshot.lock().unwrap().event_count = 2;
    prime_live(&m, &c).await;
    let task = tokio::spawn(m.clone().run_orders(c.clone(), chain_inputs()));
    while s.lock().unwrap().plans.is_empty() {
        tokio::task::yield_now().await;
    }
    {
        let mut view = c.snapshot.lock().unwrap();
        view.event_count = 3;
        view.daughters[0].retired = true;
    }
    c.event.notify_one();
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    {
        let mut view = c.snapshot.lock().unwrap();
        view.event_count = 1;
        view.daughters[0].retired = false;
    }
    tokio::time::advance(Duration::from_secs(91)).await;
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    task.abort();
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    assert!(c.sent.lock().unwrap().is_empty());
}

/// C5.4 "Refuse to start a new provider create on invalid or unknown proof": an order of a
/// packaged daughter release whose facts the read does not prove stays pending; it never
/// takes the miner path (no TDA1, no console work).
#[tokio::test(start_paused = true)]
async fn a_daughter_order_without_proved_facts_stays_pending() {
    for live in [true, false] {
        let s = state(vec![Attempt::Success]);
        let m = daughter_module(s.clone(), target(1), Some(TENANT));
        let c = daughter_chain(facts());
        c.snapshot.lock().unwrap().daughters.clear();
        c.prime_live.store(live, Ordering::Relaxed);
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert!(c.sent.lock().unwrap().is_empty(), "live {live}");
        assert!(s.lock().unwrap().calls.is_empty(), "live {live}");
    }
}

/// T §22, "Deployment order": only a miner order may get another release than the one it names. A
/// daughter order whose release the module image does not have stays pending and gets no miner.
#[tokio::test(start_paused = true)]
async fn a_daughter_order_of_an_absent_release_gets_no_miner() {
    for live in [true, false] {
        let s = state(vec![Attempt::Success]);
        let m = module(s.clone());
        let c = Chain::new(vec![DeployOrder {
            release_id: [0x89; 32],
            ..order(1)
        }]);
        c.snapshot.lock().unwrap().daughter_orders.insert(1);
        c.prime_live.store(live, Ordering::Relaxed);
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert!(c.sent.lock().unwrap().is_empty(), "live {live}");
        assert!(s.lock().unwrap().calls.is_empty(), "live {live}");
    }
}

/// Chain reads of the order worker over many yields under the paused clock, after the
/// deadlines due at its start were served: without an event or a new deadline it waits.
async fn reads_while_waiting(m: &Arc<Deployment>, c: &Arc<Chain>) -> (usize, usize) {
    let task = tokio::spawn(m.clone().run_orders(c.clone(), chain_inputs()));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let before = c.snapshot_count.load(Ordering::Relaxed);
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    let after = c.snapshot_count.load(Ordering::Relaxed);
    task.abort();
    (before, after)
}

/// Market D3/D4 (revised): a TDA2 in scope whose `not_active` refusal is proved is resent once
/// on the read of that refusal, with no timer, and the worker then waits for chain events.
#[tokio::test(start_paused = true)]
async fn a_due_tda2_resend_in_scope_is_sent_and_then_waits() {
    let s = state(vec![Attempt::Success]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = Arc::new(daughter_chain(facts()));
    step(&m, &c).await;
    assert_eq!(tda2(&c).len(), 1, "the success is sent");
    // A resend is due only after a proved `not_active` refusal of its nonce (D3).
    c.snapshot.lock().unwrap().answer_refusals = vec![(1, NOT_ACTIVE)];
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
    assert_eq!(tda2(&c).len(), 2, "one resend");
}

/// Technical section 22.6, daughter console scope, with market D3: a due TDA2 resend whose
/// console session is no longer the frozen tenant's waits for the next interval.
#[tokio::test(start_paused = true)]
async fn a_due_tda2_resend_out_of_the_tenant_scope_waits_for_the_d3_interval() {
    let s = state(vec![Attempt::Success]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = Arc::new(daughter_chain(facts()));
    step(&m, &c).await;
    assert_eq!(tda2(&c).len(), 1, "the success is sent");
    // A resend is due only after a proved `not_active` refusal of its nonce (D3).
    c.snapshot.lock().unwrap().answer_refusals = vec![(1, NOT_ACTIVE)];
    install(&m, b"other-tenant-token", None);
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
}

/// C5.4 (unknown stays pending) with market D3: a due TDA2 resend whose order facts drop out
/// of the read waits for the next interval.
#[tokio::test(start_paused = true)]
async fn a_due_tda2_resend_without_proved_facts_waits_for_the_d3_interval() {
    let s = state(vec![Attempt::Success]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = Arc::new(daughter_chain(facts()));
    step(&m, &c).await;
    assert_eq!(tda2(&c).len(), 1, "the success is sent");
    // A resend is due only after a proved `not_active` refusal of its nonce (D3).
    c.snapshot.lock().unwrap().answer_refusals = vec![(1, NOT_ACTIVE)];
    c.snapshot.lock().unwrap().daughters.clear();
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
}

/// A due TDD1 resend whose console session is no longer the frozen tenant's waits for the
/// next interval.
#[tokio::test(start_paused = true)]
async fn a_due_tdd1_resend_out_of_the_tenant_scope_waits_for_the_d3_interval() {
    let (_, _, m, c) = delivered().await;
    let c = Arc::new(c);
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    step(&m, &c).await;
    assert!(c
        .sent
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .answer
        .starts_with(b"TDD1"));
    let sent = c.sent.lock().unwrap().len() as u64;
    c.snapshot.lock().unwrap().answer_refusals = vec![(sent, NOT_ACTIVE)];
    install(&m, b"other-tenant-token", None);
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
}

/// Market D4 deletion retries: an unconfirmed disposal cleanup whose next
/// read finds the serving pair unknown waits for the next interval.
#[tokio::test(start_paused = true)]
async fn a_due_cleanup_with_an_unknown_serving_pair_waits_for_the_d3_interval() {
    let (s, _, m, c) = delivered().await;
    let c = Arc::new(c);
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    s.lock().unwrap().fail_find = true;
    let sent = c.sent.lock().unwrap().len();
    step(&m, &c).await;
    assert_eq!(
        c.sent.lock().unwrap().len(),
        sent,
        "no TDD1 without confirmed absence"
    );
    s.lock().unwrap().fail_find = false;
    c.snapshot.lock().unwrap().daughters[0].serving = None;
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
}

/// Missing or conflicting delivery history leaves the disposal pending (technical section
/// 22.6); a due cleanup then waits for the next interval.
#[tokio::test(start_paused = true)]
async fn a_due_cleanup_with_missing_delivery_history_waits_for_the_d3_interval() {
    let (s, _, m, c) = delivered().await;
    let c = Arc::new(c);
    let recorded = c.snapshot.lock().unwrap().daughters[0].recorded.unwrap();
    c.snapshot.lock().unwrap().daughters[0].delete = Some(recorded);
    s.lock().unwrap().fail_find = true;
    let sent = c.sent.lock().unwrap().len();
    step(&m, &c).await;
    assert_eq!(
        c.sent.lock().unwrap().len(),
        sent,
        "no TDD1 without confirmed absence"
    );
    s.lock().unwrap().fail_find = false;
    c.snapshot.lock().unwrap().daughters[0].recorded = Some([0x0d; 32]);
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
}

/// R7 `delete_machine` "forecloses later recording": a TDA2 still unacknowledged at the
/// undelivered disposal is no longer due, also after R7 completed the deletion.
#[tokio::test(start_paused = true)]
async fn a_held_tda2_is_dropped_at_the_disposal_of_its_order() {
    let s = state(vec![Attempt::Success]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = Arc::new(daughter_chain(facts()));
    step(&m, &c).await;
    assert_eq!(tda2(&c).len(), 1, "the success is sent");
    // A resend is due only after a proved `not_active` refusal of its nonce (D3).
    c.snapshot.lock().unwrap().answer_refusals = vec![(1, NOT_ACTIVE)];
    c.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
    step(&m, &c).await;
    assert_eq!(
        answer::decode_disposal(&c.sent.lock().unwrap()[1].answer)
            .unwrap()
            .outcome,
        0,
        "the locally recorded success proves the provider outcome"
    );
    c.snapshot.lock().unwrap().daughters[0].deleted = true;
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
    let delivered = c
        .sent
        .lock()
        .unwrap()
        .iter()
        .filter(|sent| sent.answer.starts_with(b"TDA2"))
        .count();
    assert_eq!(delivered, 1, "no TDA2 resend after the disposal");
}

/// Market D5 gate with D4: a due next attempt of an order that is no longer eligible (another
/// seller's delivery won the buyer order) waits for the next interval.
#[tokio::test(start_paused = true)]
async fn a_due_attempt_on_an_ineligible_order_waits_for_the_d3_interval() {
    let s = state(vec![Attempt::Fail(DeployStep::Request, None, None)]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = Arc::new(daughter_chain(facts()));
    step(&m, &c).await;
    let sent = tda2(&c);
    assert_eq!(sent.len(), 1);
    assert!(matches!(&sent[0].0.body, AnswerBody::Failure { .. }));
    c.acknowledge();
    step(&m, &c).await;
    c.snapshot.lock().unwrap().daughters[0].buyer = ACTIVE;
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
}

/// Interfaces §3 for TDX dstack: "release_id matches actual app_info.compose_hash; compose_sha256
/// commits exact compose bytes": the packaged compose is the preimage of both.
#[tokio::test]
async fn a_dstack_daughter_is_packaged_only_with_the_compose_of_its_release() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sandbox_records::Launch;
    let compose = br#"{"name":"daughter"}"#;
    let release: [u8; 32] = Sha256::digest(compose).into();
    let packaged = |release_id: [u8; 32], artifact: &[u8]| {
        let mut manifest = crate::tests::daughter_chain::packaged().manifest;
        manifest.release_id = release_id;
        manifest.launch = Launch::Dstack {
            compose_sha256: release,
            measurements: br#"{"os_images":[]}"#.to_vec(),
        };
        manifest.hosting_profiles = vec![HostingProfile {
            platform: "tdx".into(),
            launch: "dstack".into(),
            artifact_release_ids: vec![release_id],
            ..hosting_profile("dummy", Route::Module)
        }];
        let entry = json!([{"manifest":STANDARD.encode(manifest.to_canonical()),"artifact":STANDARD.encode(artifact)}]);
        let entries: Vec<_> = serde_json::from_value(entry).unwrap();
        let mut read = crate::runtime::packaged_daughters(&entries)?;
        let daughter = read.remove(0).release();
        load_release(Default::default(), target(1), daughter)
    };
    assert_eq!(packaged(release, compose).err(), None);
    let mut changed = compose.to_vec();
    changed[2] ^= 1;
    let error = packaged(release, &changed).err().unwrap();
    assert_eq!(error, "invalid packaged daughter");
    let error = packaged([0x77; 32], compose).err().unwrap();
    assert_eq!(error, "invalid packaged daughter release");
}

#[cfg(feature = "test-certificates")]
mod cancellation {
    use super::*;

    #[derive(PartialEq, Debug)]
    enum During {
        Upload,
        Boot,
        Delivery,
        Queue,
    }

    async fn cancel(phase: During) {
        let s = state(vec![Attempt::Success, Attempt::Success]);
        let t = target(1);
        let m = pinned(&s, &t);
        let c = Arc::new(daughter_chain(facts()));
        let queued = phase == During::Queue;
        if queued {
            push_second(&c, &t);
            t.order.store(1, Ordering::Relaxed);
        }
        if phase == During::Upload || queued {
            let duration = if queued { 3 } else { 2 };
            s.lock().unwrap().console_step = Some((
                Some(DeployStep::Upload),
                Some(Duration::from_secs(duration)),
            ));
        }
        t.pause_boot.store(phase == During::Boot, Ordering::Relaxed);
        if phase == During::Delivery {
            let chain = c.clone();
            *t.on_boot.lock().unwrap() = Some(Box::new(move || {
                // R7 wins while the final Boot evidence is being returned.
                chain.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
                chain.event.notify_one();
            }));
        }
        prime_live(&m, &c).await;
        let task = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(s.lock().unwrap().plans.len(), 1);
        if queued {
            c.snapshot.lock().unwrap().daughters[1].delete = Some([0; 32]);
            c.event.notify_one();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(c.sent.lock().unwrap().is_empty());
            push_daughter(&c, &t, 3);
        } else {
            push_second(&c, &t);
        }
        c.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
        c.event.notify_one();
        tokio::time::sleep(Duration::from_secs(2)).await;
        task.abort();
        let calls = s.lock().unwrap().calls.clone();
        assert_eq!(s.lock().unwrap().plans.len(), 2, "{phase:?} {calls:?}");
        assert!(calls.contains(&"delete-image:image-0".to_string()));
        let sent = c.sent.lock().unwrap();
        let mut disposed = Vec::new();
        let mut delivered = Vec::new();
        for send in sent.iter() {
            if let Ok(disposal) = answer::decode_disposal(&send.answer) {
                assert_eq!(disposal.outcome, 0);
                disposed.push(disposal.order);
            } else {
                let (answer, _) = answer::decode_daughter(&send.answer).unwrap();
                assert!(matches!(answer.body, AnswerBody::Success { .. }));
                delivered.push(answer.order);
            }
        }
        assert!(disposed.contains(&1));
        if queued {
            assert!(disposed.contains(&2));
        }
        assert_eq!(delivered, [if queued { 3 } else { 2 }]);
    }

    #[tokio::test(start_paused = true)]
    async fn during_boot() {
        cancel(During::Boot).await
    }

    #[tokio::test(start_paused = true)]
    async fn during_upload() {
        cancel(During::Upload).await
    }

    #[tokio::test(start_paused = true)]
    async fn at_delivery() {
        cancel(During::Delivery).await
    }

    #[tokio::test(start_paused = true)]
    async fn while_queued() {
        cancel(During::Queue).await
    }
}

/// R7 and S6 with receipts but no operation history.
mod disposal_steps {
    use super::*;

    const PAUSE: u64 = 10;

    /// The console is in `step` for `lasts` (None for a halted guest) when order 1 is cancelled
    /// 36 seconds after its attempt began. Returns the seconds, since the attempt began, of the
    /// second deployment, of every deletion and of every signed disposal in the next 48 hours.
    pub(super) async fn cancelled(
        m: Arc<Deployment>,
        s: Arc<Mutex<State>>,
        c: Arc<Chain>,
        step: Option<DeployStep>,
        lasts: Option<Duration>,
        second: impl FnOnce(&Chain),
    ) -> (Option<u64>, Vec<(String, u64)>, Vec<(u64, u8, u64)>) {
        s.lock().unwrap().console_step = Some((step, lasts));
        prime_live(&m, &c).await;
        let task = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
        let began = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(36)).await;
        assert_eq!(s.lock().unwrap().plans.len(), 1);
        second(&c);
        c.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
        c.event.notify_one();
        let (mut next, mut deleted, mut disposed) = (None, vec![], vec![]);
        let (mut seen, mut calls) = (0, 0);
        for pass in 0..48 * 3600 / PAUSE {
            tokio::time::sleep(Duration::from_secs(if pass == 0 { 1 } else { PAUSE })).await;
            let at = began.elapsed().as_secs();
            c.snapshot.lock().unwrap().block_time += PAUSE;
            {
                let console = s.lock().unwrap();
                if next.is_none() && console.plans.len() == 2 {
                    next = Some(at);
                }
                for call in &console.calls[calls..] {
                    if call.starts_with("delete-") || call.starts_with("stop:") {
                        deleted.push((call.clone(), at));
                    }
                }
                calls = console.calls.len();
            }
            {
                let sent = c.sent.lock().unwrap();
                for send in &sent[seen..] {
                    if let Ok(disposal) = answer::decode_disposal(&send.answer) {
                        disposed.push((disposal.order, disposal.outcome, at));
                    }
                }
                seen = sent.len();
            }
            if !disposed.is_empty()
                && (next.is_some() || c.snapshot.lock().unwrap().orders.len() == 1)
            {
                break;
            }
            c.event.notify_one();
        }
        task.abort();
        (next, deleted, disposed)
    }

    #[cfg(feature = "test-certificates")]
    async fn on_the_pinned_machine(step: Option<DeployStep>, lasts: Option<u64>, second: bool) {
        let s = state(vec![Attempt::Success, Attempt::Success, Attempt::Success]);
        let t = target(1);
        let m = pinned(&s, &t);
        let c = Arc::new(daughter_chain(facts()));
        let name = format!("{step:?}");
        let result = cancelled(m, s, c, step, lasts.map(Duration::from_secs), |c| {
            if second {
                push_second(c, &t)
            }
        })
        .await;
        // A read holds no cancelled order; a change goes on to its end.
        let at = lasts.filter(|_| step.is_some()).unwrap_or(37);
        let done = result.2.first().copied().unwrap();
        assert_eq!((done.0, done.1), (1, 0));
        assert!((at..=at + PAUSE).contains(&done.2), "{done:?}");
        if second {
            assert_eq!(result.0, Some(done.2));
        }
        if step.is_some() {
            assert!(result.1.contains(&("delete-image:image-0".into(), done.2)));
        }
        if step == Some(DeployStep::Start) {
            assert!(result.1.contains(&("stop:123".into(), done.2)));
        }
        println!(
            "R7 pinned cancel at 36 s in {name}, console lasts {lasts:?} s: \
             second order starts {:?}, deletions {:?}, TDD1 (order, outcome, second) {:?}",
            result.0, result.1, result.2
        );
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn accepted_selection_needs_an_unlocked_read_and_absence() {
        let (s, t) = (state(vec![Attempt::Success]), target(1));
        s.lock().unwrap().selection_locked = true;
        s.lock().unwrap().console_step = Some((Some(DeployStep::Start), Some(HOUR * 2)));
        let m = pinned(&s, &t);
        let c = daughter_chain(facts());
        step(&m, &c).await;
        c.acknowledge();
        c.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
        let disposed = || {
            c.sent.lock().unwrap().iter().any(|sent| {
                answer::decode_disposal(&sent.answer).is_ok_and(|d| d.order == 1 && d.outcome == 0)
            })
        };
        step(&m, &c).await;
        assert!(!disposed());
        assert!(!s.lock().unwrap().calls.contains(&"stop:123".into()));
        s.lock().unwrap().selection_locked = false;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert!(disposed());
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn locked_console_turns() {
        for stopping in [false, true] {
            for other in [false, true] {
                let (s, t) = (state(vec![Attempt::Success; 4]), target(1));
                if stopping {
                    t.wrong_hosts.store(1, Ordering::Relaxed);
                    s.lock().unwrap().stop_locked = true;
                } else {
                    s.lock().unwrap().selection_locked = true;
                    s.lock().unwrap().console_step =
                        Some((Some(DeployStep::Start), Some(HOUR * 2)));
                }
                let mut m = pinned(&s, &t);
                let c = Arc::new(daughter_chain(facts()));
                if other {
                    Arc::get_mut(&mut m)
                        .unwrap()
                        .providers
                        .get_mut("dummy-sandbox")
                        .unwrap()
                        .profile
                        .params = json!({"plan":{"server_id":124}});
                    install_at(&m, "dummy-sandbox", TOKEN.as_bytes(), Some(TENANT));
                }
                prime_live(&m, &c).await;
                let worker = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert_eq!(s.lock().unwrap().plans.len(), 1);
                if other {
                    c.snapshot.lock().unwrap().orders.push(DeployOrder {
                        provider: "dummy-sandbox".into(),
                        ..order(2)
                    });
                } else {
                    push_second(&c, &t);
                }
                c.event.notify_one();
                tokio::time::sleep(Duration::from_secs(7_100)).await;
                // Only another order on this machine waits for the console lock.
                assert_eq!(s.lock().unwrap().plans.len(), if other { 2 } else { 1 });
                tokio::time::sleep(Duration::from_secs(1)).await;
                tokio::time::sleep(Duration::from_secs(200)).await;
                worker.abort();
                // An attempt on a host that the policy does not admit installs once more.
                let installed = 2 + usize::from(stopping);
                assert_eq!(
                    s.lock().unwrap().plans.len(),
                    installed,
                    "{stopping} {other}"
                );
                if !other {
                    let (last, _) = tda2(&c).pop().unwrap();
                    assert_eq!(last.order, 2);
                    assert!(matches!(last.body, AnswerBody::Success { .. }));
                }
            }
        }
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn cancel_at_terminal_boundaries() {
        for phase in ["list", "refused", "replaced"] {
            let (s, t) = (state(vec![Attempt::Success; 2]), target(1));
            match phase {
                "list" => s.lock().unwrap().list_delay = Some(Duration::from_secs(2)),
                "refused" => {
                    s.lock().unwrap().console_step = Some((None, Some(Duration::from_secs(2))))
                }
                _ => t.wrong_hosts.store(1, Ordering::Relaxed),
            }
            let m = pinned(&s, &t);
            let c = Arc::new(daughter_chain(facts()));
            prime_live(&m, &c).await;
            if phase == "replaced" {
                let view = c.clone();
                *t.on_boot.lock().unwrap() = Some(Box::new(move || {
                    view.pause_replacement.store(true, Ordering::Relaxed)
                }));
            }
            let worker = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
            tokio::time::sleep(Duration::from_secs(1)).await;
            if phase == "replaced" {
                assert!(s
                    .lock()
                    .unwrap()
                    .calls
                    .contains(&"delete-image:image-0".into()));
            }
            c.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
            for _ in 0..5 {
                c.event.notify_one();
                tokio::time::sleep(RETRY).await;
            }
            worker.abort();
            assert_eq!(
                s.lock().unwrap().plans.len(),
                usize::from(phase != "list"),
                "{phase}"
            );
            assert!(
                c.sent
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|send| answer::decode_disposal(&send.answer)
                        .is_ok_and(|d| d.order == 1 && d.outcome == 0)),
                "{phase}"
            );
        }
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn cancellation_waits_for_stop_and_orders_no_wrong_host_replacement() {
        let s = state(vec![Attempt::Success, Attempt::Success]);
        let stop = Arc::new(tokio::sync::Notify::new());
        s.lock().unwrap().stop_receipt = Some(stop.clone());
        let t = target(1);
        t.wrong_hosts.store(1, Ordering::Relaxed);
        let m = pinned(&s, &t);
        let c = Arc::new(daughter_chain(facts()));
        prime_live(&m, &c).await;
        let worker = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
        tokio::time::sleep(RETRY).await;
        assert!(s.lock().unwrap().calls.contains(&"stopping:123".into()));
        push_second(&c, &t);
        c.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
        c.event.notify_one();
        tokio::time::sleep(RETRY).await;
        assert!(c.sent.lock().unwrap().is_empty());
        assert_eq!(s.lock().unwrap().plans.len(), 1);
        stop.notify_one();
        tokio::time::sleep(Duration::from_secs(1)).await;
        worker.abort();
        assert_eq!(s.lock().unwrap().plans.len(), 2);
        assert!(s
            .lock()
            .unwrap()
            .calls
            .contains(&"delete-image:image-0".into()));
        assert!(c
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|send| answer::decode_disposal(&send.answer)
                .is_ok_and(|d| d.order == 1 && d.outcome == 0)));
        for send in c.sent.lock().unwrap().iter() {
            if let Ok((answer, _)) = answer::decode_daughter(&send.answer) {
                assert_eq!(answer.order, 2);
            }
        }
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn a_missing_upload_response_cannot_prove_deletion() {
        let s = state(vec![Attempt::Success]);
        s.lock().unwrap().pause_upload = true;
        let m = pinned(&s, &target(1));
        let c = Arc::new(daughter_chain(facts()));
        prime_live(&m, &c).await;
        let task = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
        tokio::time::sleep(Duration::from_secs(36)).await;
        assert_eq!(s.lock().unwrap().plans.len(), 1);
        c.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
        for _ in 0..3 {
            c.event.notify_one();
            tokio::time::sleep(HOUR).await;
        }
        task.abort();
        assert!(c
            .sent
            .lock()
            .unwrap()
            .iter()
            .all(|send| !send.answer.starts_with(b"TDD1")));
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn pinned_start_completes() {
        on_the_pinned_machine(Some(DeployStep::Start), Some(270), false).await
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn pinned_start_completes_with_a_second_order() {
        on_the_pinned_machine(Some(DeployStep::Start), Some(270), true).await
    }

    /// The live order 49: the cancelled sandbox halted, so the console never reported it up.
    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn pinned_start_never_ends_with_a_second_order() {
        on_the_pinned_machine(Some(DeployStep::Start), None, true).await
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn pinned_upload_completes() {
        on_the_pinned_machine(Some(DeployStep::Upload), Some(60), false).await
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn pinned_upload_completes_with_a_second_order() {
        on_the_pinned_machine(Some(DeployStep::Upload), Some(60), true).await
    }

    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn a_pinned_read_does_not_hold_a_cancelled_order() {
        on_the_pinned_machine(None, Some(60), true).await
    }

    /// Release behaviour: the module buys the server.
    async fn on_a_bought_machine(step: DeployStep, lasts: u64) {
        let s = state(vec![Attempt::Success, Attempt::Success, Attempt::Success]);
        let t = target(1);
        let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
        let c = Arc::new(daughter_chain(facts()));
        let name = format!("{step:?}");
        let lasts = Some(Duration::from_secs(lasts));
        let result = cancelled(m, s, c, Some(step), lasts, |c| {
            #[cfg(feature = "test-certificates")]
            push_second(c, &t);
            #[cfg(not(feature = "test-certificates"))]
            let _ = c;
        })
        .await;
        // Another server holds no order (D4): the second one starts at once.
        #[cfg(feature = "test-certificates")]
        assert_eq!(result.0, Some(37));
        assert_eq!(result.2[0], (1, 0, 277));
        assert!(result.1.contains(&("delete-machine:123".into(), 277)));
        if step != DeployStep::Order {
            assert!(result.1.contains(&("delete-image:456".into(), 277)));
        }
        println!(
            "R7 bought cancel at 36 s in {name}, console lasts {lasts:?}: next {:?}, deletions {:?}, \
             TDD1 (order, outcome, second) {:?}",
            result.0, result.1, result.2
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bought_order_completes() {
        on_a_bought_machine(DeployStep::Order, 270).await
    }

    #[tokio::test(start_paused = true)]
    async fn bought_upload_completes() {
        on_a_bought_machine(DeployStep::Upload, 270).await
    }

    #[tokio::test(start_paused = true)]
    async fn bought_start_completes() {
        on_a_bought_machine(DeployStep::Start, 270).await
    }

    /// A restarted module: the cancelled order without TDD1 is still in the chain's list.
    #[cfg(feature = "test-certificates")]
    #[tokio::test(start_paused = true)]
    async fn pinned_restart_with_an_undisposed_cancelled_order() {
        for undisposed in [true, false] {
            let s = state(vec![Attempt::Success, Attempt::Success]);
            let t = target(1);
            let c = Arc::new(daughter_chain(facts()));
            let original = pinned(&s, &t);
            s.lock().unwrap().console_step = Some((Some(DeployStep::Start), None));
            prime_live(&original, &c).await;
            let first = tokio::spawn(original.run_orders(c.clone(), chain_inputs()));
            tokio::time::sleep(Duration::from_secs(36)).await;
            assert_eq!(s.lock().unwrap().plans.len(), 1);
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            let m = pinned(&s, &t);
            {
                let mut view = c.snapshot.lock().unwrap();
                view.daughters[0].delete = Some([0; 32]);
                view.undisposed.insert(1, false);
                if !undisposed {
                    view.daughters[0].deleted = true;
                    view.undisposed.remove(&1);
                }
            }
            let task = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
            tokio::time::sleep(Duration::from_secs(1)).await;
            push_second(&c, &t);
            c.event.notify_one();
            let began = tokio::time::Instant::now();
            let mut next = None;
            for _ in 0..3 * 3600 / PAUSE {
                tokio::time::sleep(Duration::from_secs(PAUSE)).await;
                c.snapshot.lock().unwrap().block_time += PAUSE;
                c.event.notify_one();
                if s.lock().unwrap().plans.len() == 2 {
                    next = Some(began.elapsed().as_secs());
                    break;
                }
            }
            task.abort();
            // A restart holds no machine: the console's listing settles the order (S6).
            assert_eq!(next, Some(PAUSE), "undisposed={undisposed}");
            let signed = c
                .sent
                .lock()
                .unwrap()
                .iter()
                .any(|send| send.answer.starts_with(b"TDD1"));
            assert_eq!(signed, undisposed);
            println!(
                "S6 restart, cancelled order undisposed={undisposed}: \
                 the next order starts at {next:?} s"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn reconciled_cancelled_selection_releases_the_ordered_machine() {
    let s = state(vec![Attempt::Success]);
    s.lock().unwrap().selection_locked = true;
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = Arc::new(daughter_chain(facts()));
    let (_, deleted, signed) =
        disposal_steps::cancelled(m, s, c, Some(DeployStep::Start), Some(HOUR * 2), |_| {}).await;
    assert!(deleted.iter().any(|(call, _)| call == "delete-machine:123"));
    assert_eq!(signed[0].1, 0);
}

/// A selection that the console keeps locked for two hours still delivers, and the paid end
/// releases the ordered machine.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn paid_end_after_a_long_locked_selection_releases_the_ordered_machine() {
    let s = state(vec![Attempt::Success; 2]);
    s.lock().unwrap().selection_locked = true;
    s.lock().unwrap().console_step = Some((Some(DeployStep::Start), Some(HOUR * 2)));
    let t = target(1);
    let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    let c = daughter_chain(facts());
    let began = tokio::time::Instant::now();
    step(&m, &c).await;
    assert_eq!(began.elapsed(), HOUR * 2);
    record(&c, 1, ACTIVE);
    s.lock().unwrap().selection_locked = false;
    c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Active { ends_at: 0 };
    step(&m, &c).await;
    assert_eq!(deletions(&s)[0], "delete-machine:123");
}

/// Shared machine, measured from the first deployment. The last column is the
/// deployed second delivery less its 285 s provisioning time (D5, T section 22).
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn accepted_cleanup_does_not_cost_the_next_order_a_retry() {
    cleanup_delivery(false).await;
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn failed_cleanup_read_does_not_delay_reuse() {
    cleanup_delivery(true).await;
}

#[cfg(feature = "test-certificates")]
async fn cleanup_delivery(fail_read: bool) {
    use tokio::time::{sleep, Instant};
    for (close, placed, latest) in [
        (1180, 40, 1265),
        (1210, 40, 1295),
        (1750, 40, 1835),
        (1780, 40, 1865),
        (2085, 2090, 2170),
    ] {
        let s = state(vec![Attempt::Success, Attempt::Success]);
        let t = target(1);
        let m = pinned(&s, &t);
        let began = Instant::now();
        let (_, _, _, c) = delivered_by(s.clone(), t.clone(), m.clone()).await;
        let c = Arc::new(c);
        c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Active { ends_at: u64::MAX };
        s.lock().unwrap().stop_locked = true;
        s.lock().unwrap().fail_reuse_once = fail_read;
        let task = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
        for at in 1..=latest {
            sleep(Duration::from_secs(1)).await;
            if at == placed {
                push_second(&c, &t);
            }
            if at == close {
                let mut view = c.snapshot.lock().unwrap();
                view.daughters[0].buyer = BuyerOrder::Closed;
                view.daughters[0].delete = view.daughters[0].recorded;
            }
            if at == close + 10 {
                s.lock().unwrap().selection_locked = true;
            }
            if at == close + 70 {
                s.lock().unwrap().selection_locked = false;
                s.lock().unwrap().stop_locked = false;
            }
            c.event.notify_one();
            if s.lock().unwrap().plans.len() == 2 {
                break;
            }
        }
        task.abort();
        let console = s.lock().unwrap();
        assert_eq!(console.plans.len(), 2, "closed at {close}");
        assert!(began.elapsed().as_secs() <= latest);
        assert!(console.calls.iter().any(|call| call == "reuse:123"));
    }
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_cancelled_selection_is_disposed_of_once_the_console_shows_it() {
    let (s, t) = (state(vec![Attempt::Success]), target(1));
    s.lock().unwrap().selection_locked = true;
    let m = pinned(&s, &t);
    let c = Arc::new(daughter_chain(facts()));
    let (_, _, signed) = disposal_steps::cancelled(
        m,
        s.clone(),
        c,
        Some(DeployStep::Start),
        Some(HOUR * 2),
        |_| s.lock().unwrap().selection_locked = false,
    )
    .await;
    assert!((37..=47).contains(&signed[0].2), "{signed:?}");
}

#[tokio::test(start_paused = true)]
async fn a_refused_deletion_is_asked_again_after_a_pause() {
    let s = state(vec![Attempt::Success]);
    s.lock().unwrap().fail_deletes = true;
    s.lock().unwrap().selection_locked = true;
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = Arc::new(daughter_chain(facts()));
    let (_, deleted, _) =
        disposal_steps::cancelled(m, s, c, Some(DeployStep::Start), Some(HOUR * 2), |_| {}).await;
    let mut requests = deleted
        .iter()
        .filter(|(call, _)| call == "delete-machine:123");
    let first = requests.next().unwrap().1;
    let second = requests.next().unwrap().1;
    assert!(
        (5..=10).contains(&(second - first)),
        "asked again after a pause"
    );
}

#[tokio::test(start_paused = true)]
async fn lost_purchase_reuses_the_server_listed_on_retry() {
    let s = state(vec![Attempt::UnknownCreate, Attempt::Success]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = daughter_chain(facts());
    step(&m, &c).await;
    c.acknowledge();
    step(&m, &c).await;
    let label = crate::orders::order_label(&order_contract(), 1);
    s.lock()
        .unwrap()
        .labelled
        .get_mut(&label)
        .unwrap()
        .machine_ids
        .push("777".into());
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let state = s.lock().unwrap();
    assert_eq!(state.plans[1], json!({"server_id":777}));
    assert!(state.calls.iter().any(|call| call == "reuse:777"));
    assert!(!state.calls.iter().any(|call| call == "delete-machine:777"));
}

#[tokio::test(start_paused = true)]
async fn payment_required_only_ends_the_new_sandbox() {
    let (s, t, _, c) = delivered().await;
    c.snapshot.lock().unwrap().daughters[0].buyer = ACTIVE;
    s.lock().unwrap().find_status = Some(402);
    let m = daughter_module(s.clone(), t.clone(), Some(TENANT));
    c.prime_live.store(false, Ordering::Relaxed);
    step(&m, &c).await;
    // The order contract already recorded delivery even if the verifier read lags.
    c.snapshot.lock().unwrap().results.clear();
    let m = daughter_module(s.clone(), t, Some(TENANT));
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    assert!(deletions(&s).is_empty());

    let s = state(vec![Attempt::Success]);
    let c = Chain::new(vec![order(1)]);
    step(&module(s.clone()), &c).await;
    c.acknowledge();
    s.lock().unwrap().find_status = Some(402);
    c.prime_live.store(false, Ordering::Relaxed);
    step(&module(s.clone()), &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    assert!(deletions(&s).is_empty());

    let c = daughter_chain(facts());
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    step(&m, &c).await;
    c.acknowledge();
    step(&m, &c).await;
    assert!(
        matches!(&tda2(&c)[0].0.body, AnswerBody::Failure { code, .. } if code == "provider_rejected_402")
    );
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    assert!(deletions(&s).is_empty());
}

/// D4 closes the order immediately. Cleanup remains due until the machine is gone.
#[tokio::test(start_paused = true)]
async fn a_final_refusal_leaves_only_the_deletion_due() {
    let s = state(vec![Attempt::Refused(DeployStep::Order, || {
        PluginError::Provider(402)
    })]);
    let m = daughter_module(s.clone(), target(1), Some(TENANT));
    let c = daughter_chain(facts());
    s.lock().unwrap().fail_deletes = true;
    step(&m, &c).await;
    assert!(
        matches!(&tda2(&c)[0].0.body, AnswerBody::Failure { code, .. }
        if code == "provider_rejected_402")
    );
    c.acknowledge();
    step(&m, &c).await;
    assert_eq!(deletions(&s), ["delete-machine:123"]);
    for seconds in 1..=3 {
        tokio::time::advance(Duration::from_secs(seconds) - Duration::from_millis(1)).await;
        step(&m, &c).await;
        assert_eq!(deletions(&s).len(), seconds as usize);
        s.lock().unwrap().fail_deletes = seconds < 3;
        tokio::time::advance(Duration::from_millis(1)).await;
        step(&m, &c).await;
        assert_eq!(deletions(&s).len(), seconds as usize + 1);
    }
    tokio::time::advance(Duration::from_secs(4)).await;
    step(&m, &c).await;
    assert_eq!(deletions(&s), ["delete-machine:123"; 4]);
    assert!(s
        .lock()
        .unwrap()
        .labelled
        .values()
        .all(|resources| resources.machine_ids.is_empty()));
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    assert_eq!(c.sent.lock().unwrap().len(), 1);
}
