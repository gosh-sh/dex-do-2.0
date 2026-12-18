//! Module daughter orders (market D5; technical sections 22 and 22.6, canon changes C5.4,
//! C5.5, C5.7 and C6.1): the eligibility gate before console work, certification by the Boot
//! proof, TDA2, recheck mode 1 and the signed disposal TDD1. Evidence is synthetic only.

use super::*;
use crate::daughter::{BuyerOrder, Facts, Relay, RelayMode};
use crate::DaughterRelease;
use sandbox_records::{
    canon::{self, Origin},
    sbc3, Boot, BootKey, DaughterOrder, Placement, Profile, Record,
};
use tee_miner_verifier as verifier;

#[allow(
    dead_code,
    clippy::duplicate_mod,
    reason = "the shared synthetic daughter fixture builds on the synthetic SNP report builder"
)]
#[path = "../../../../tests/sandbox/synthetic_daughter.rs"]
mod synthetic;

const DAUGHTER_IMAGE: &[u8] = b"MZ\0test-only synthetic daughter UKI";
const TENANT: [u8; 32] = [0x7e; 32];
const GENERATION: u64 = 2;
const MODULE_RELEASE: [u8; 32] = [0x71; 32];
const NETWORK: [u8; 32] = [0x4e; 32];

fn daughter_release() -> [u8; 32] {
    Sha256::digest(DAUGHTER_IMAGE).into()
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
        },
        recorded: None,
        delivery: None,
        delete: None,
        deleted: false,
        relay: None,
    }
}

/// The daughter's Boot for `challenge` on the provisioned machine, with its VLEK evidence.
struct DaughterTarget {
    /// The daughter's current TLS key; a rekey replaces it (Extensions X12).
    tls: Mutex<SyntheticSnp>,
    /// The order the Boot names; another order makes it a foreign allocation.
    order: u64,
    challenges: Mutex<Vec<[u8; 32]>>,
    /// The first boots answer from a host the trust policy does not admit.
    wrong_hosts: std::sync::atomic::AtomicUsize,
    /// Runs at the next boot, while the attempt certifies.
    on_boot: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl DaughterTarget {
    fn boot(&self) -> Boot {
        Boot {
            network: NETWORK,
            placement: Placement::Module {
                hosting_profile_sha256: [0x58; 32],
                module_operator: OPERATOR,
                order: self.order,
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
            endpoint: Origin(MACHINE_ADDRESS.parse().unwrap()),
            key: BootKey::MachineIdSha256(Sha256::digest(b"123").into()),
        }
    }
}

#[async_trait]
impl MinerTransport for DaughterTarget {
    async fn attest(&self, _: &str, _: [u8; 32]) -> Result<MinerAttestation, String> {
        Err("not a miner".into())
    }
    async fn daughter_boot(
        &self,
        address: &str,
        challenge: [u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        assert_eq!(address, MACHINE_ADDRESS);
        self.challenges.lock().unwrap().push(challenge);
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
        Duration::ZERO,
    )
}

/// A module with these packaged daughter reference measurements and first try.
fn measured_daughter_module(
    state: Arc<Mutex<State>>,
    target: Arc<DaughterTarget>,
    tenant: Option<[u8; 32]>,
    measurements: Vec<u8>,
    first_try: Duration,
) -> Arc<Deployment> {
    let miner = Sha256::digest(IMAGE).into();
    let mut policy = synthetic::trust();
    policy.snp.uki = SyntheticSnp::new().policy(miner).snp.uki;
    let collateral: verifier::Collateral =
        serde_json::from_slice(&synthetic::collateral()).unwrap();
    let deployment = Deployment::new_for_test(
        DeploymentInputs {
            profiles_json: serde_json::to_vec(&json!({"v":1,"profiles":{"dummy":{"plugin":"dummy",
                "origins":{"api":"https://dummy.invalid"},"params":{"plan":{"name":"packaged-default"}}}}}))
            .unwrap(),
            releases: vec![Release {
                release_id: miner,
                image: IMAGE.to_vec(),
            }],
            daughters: vec![DaughterRelease {
                release_id: daughter_release(),
                platform: verifier::Platform::Snp,
                measurements,
                image: DAUGHTER_IMAGE.to_vec(),
            }],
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
            first_try,
            poll_interval: Duration::from_secs(10),
        },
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
    let provider = &deployment.providers["dummy"];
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
        order,
        challenges: Mutex::new(vec![]),
        wrong_hosts: Default::default(),
        on_boot: Mutex::new(None),
    })
}

fn daughter_chain(facts: Facts) -> Chain {
    let chain = Chain::new(vec![daughter_event()]);
    chain.snapshot.lock().unwrap().daughters = vec![facts];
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
        if machine_id == "123" && address == MACHINE_ADDRESS)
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
    f.buyer = BuyerOrder::Ineligible;
    cases.push((f, Some(TENANT)));
    let mut f = facts();
    f.buyer = BuyerOrder::Pending {
        order: [0x52; 64],
        customer_pubkey: [0x53; 32],
        nonce: [0x54; 32],
        init_hash: [0x56; 32],
        seller_wallet: [0x57; 64],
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

fn signed_recheck(m: &Deployment, body: &Value) -> axum::http::Request<axum::body::Body> {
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

#[tokio::test(start_paused = true)]
async fn an_undelivered_disposal_confirms_absence_and_uses_outcome_2_only_after_retirement() {
    for (retired, fail_deletes) in [(false, false), (true, false), (true, true)] {
        let s = state(vec![]);
        let label = crate::orders::order_label(&order_contract(), 1);
        s.lock().unwrap().labelled.insert(
            label,
            ConsoleResources {
                machine_ids: vec!["777".into()],
                image_ids: vec!["778".into()],
            },
        );
        s.lock().unwrap().fail_deletes = fail_deletes;
        let m = daughter_module(s.clone(), target(1), Some(TENANT));
        let mut f = facts();
        f.retired = retired;
        f.delete = Some([0; 32]);
        let c = daughter_chain(f);
        step(&m, &c).await;
        assert!(s.lock().unwrap().plans.is_empty());
        let sent = c.sent.lock().unwrap().clone();
        if fail_deletes {
            assert!(sent.is_empty());
            continue;
        }
        let d = answer::decode_disposal(&sent[0].answer).unwrap();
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
    for (mode, serving, relayed) in [
        (RelayMode::Certify, Some((MODULE_RELEASE, GENERATION)), true),
        (
            RelayMode::Certify,
            Some((MODULE_RELEASE, GENERATION + 1)),
            false,
        ),
        (
            RelayMode::Record,
            Some((MODULE_RELEASE, GENERATION + 1)),
            true,
        ),
    ] {
        let s = state(vec![]);
        let m = daughter_module(s.clone(), target(1), Some(TENANT));
        assert_ne!(m.core.signing_pubkey()[..], original.answer[4..36]);
        let mut f = relay_facts(mode, &original);
        f.serving = serving;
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
        assert_eq!(
            sent,
            vec![DeployAnswer {
                relay: Some((mode.name(), m.core.signing_pubkey())),
                ..original.clone()
            }]
        );
        // V12 relay: "the original `answer` and `answer_sig`, the current `module_pubkey` and
        // one optional `relay` field", exactly these four fields.
        let fields: serde_json::Value = serde_json::from_str(&sent[0].fields()).unwrap();
        assert_eq!(
            fields,
            serde_json::json!({"answer": hex::encode(&original.answer),
                "answer_sig": hex::encode(original.answer_sig),
                "module_pubkey": hex::encode(m.core.signing_pubkey()),
                "relay": mode.name()})
        );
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
            mode: RelayMode::Dispose,
            answer: tdd1.answer.clone(),
            answer_sig: tdd1.answer_sig,
        });
        let view = daughter_chain(f);
        view.snapshot.lock().unwrap().results = c.snapshot.lock().unwrap().results.clone();
        step(&m, &view).await;
        let sent = view.sent.lock().unwrap().clone();
        if relayed {
            assert_eq!(
                sent,
                vec![DeployAnswer {
                    relay: Some(("dispose", m.core.signing_pubkey())),
                    ..tdd1.clone()
                }]
            );
        } else {
            assert!(sent.is_empty());
        }
        assert!(s.lock().unwrap().calls.is_empty());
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
    for buyer in [BuyerOrder::Ineligible, BuyerOrder::Unknown] {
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
        Duration::ZERO,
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
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let plans = s.lock().unwrap().plans.clone();
    assert_eq!(plans.len(), 2);
    assert!(plans[1].get("server_id").is_none(), "{plans:?}");
}

/// A test signature of `bytes` by the module key of `m`.
fn signed_by(m: &Deployment, bytes: Vec<u8>) -> DeployAnswer {
    DeployAnswer {
        nitro_verifier: chain_inputs().nitro_verifier,
        answer_sig: crate::certificate::decode_hex(
            &m.core.sign_digest(&Sha256::digest(&bytes).into()),
        )
        .unwrap(),
        answer: bytes,
        relay: None,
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
        Duration::from_secs(90),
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

/// Market D4 deletion retries at `DEPLOY_RETRY`: an unconfirmed disposal cleanup whose next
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
    assert!(c
        .sent
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .answer
        .starts_with(b"TDD1"));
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
    c.snapshot.lock().unwrap().daughters[0].buyer = BuyerOrder::Ineligible;
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    let (before, after) = reads_while_waiting(&m, &c).await;
    assert!(after <= before + 1, "{before} -> {after} chain reads");
}
