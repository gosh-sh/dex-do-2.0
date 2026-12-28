//! Deterministic paid-order acceptance with a local console and chain boundary.

#[path = "stand_e2e.rs"]
mod stand_e2e;

#[path = "daughter_orders.rs"]
mod daughter_orders;

use super::support::*;
use super::tls_fixture::{ManifestVersion, ReportCase, SyntheticSnp, NOW};
use super::vcek_fixture::{Fault, Fixture, Product, Target as Host, NOW as HOST_NOW};
use crate::answer::{self, AnswerBody, DeleteFailure, Resource, Step};
use crate::orders::{
    prior_send, ChainSnapshot, DeployAnswer, DeployOrder, DeployResult, DeploymentChain, PriorSend,
    NOT_ACTIVE,
};

#[tokio::test(start_paused = true)]
async fn compact_result_acknowledges_only_the_exact_signed_answer_digest() {
    let m = module(state(vec![Attempt::Success]));
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    let sent = c.sent.lock().unwrap()[0].clone();
    let mut result = DeployResult::from_answer(&sent, OPERATOR).unwrap();
    assert_eq!(result.machine_id_sha256, Sha256::digest(b"123").as_slice());
    assert_eq!(result.image_id_sha256, Sha256::digest(b"456").as_slice());
    // A failure summary with matching bindings but a different digest cannot
    // acknowledge the pending answer or authorize a new attempt.
    result.kind = 1;
    result.code = "provider_error".into();
    let mut wrong_digest = result.clone();
    wrong_digest.answer_sha256[0] ^= 1;
    let mut wrong_operator = result.clone();
    wrong_operator.operator[0] ^= 1;
    let mut wrong_wallet = result.clone();
    wrong_wallet.wallet[0] ^= 1;
    let mut wrong_emitter = result.clone();
    wrong_emitter.nitro_verifier[0] ^= 1;
    for (index, mismatched) in [
        wrong_digest,
        wrong_operator,
        wrong_wallet,
        wrong_emitter,
        DeployResult {
            attempt: 2,
            ..result.clone()
        },
        DeployResult { order: 2, ..result },
    ]
    .into_iter()
    .enumerate()
    {
        c.snapshot.lock().unwrap().results = vec![mismatched];
        // D3: each resend follows its own proved refusal (G11).
        c.snapshot.lock().unwrap().answer_refusals =
            (1..=index as u64 + 1).map(|n| (n, NOT_ACTIVE)).collect();
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        assert_eq!(c.sent.lock().unwrap().len(), index + 2);
        assert_eq!(c.sent.lock().unwrap()[index + 1], sent);
    }
}

#[tokio::test(start_paused = true)]
async fn compact_summary_preserves_the_full_identifier_scope_and_rejects_invalid_shapes() {
    let m = module(state(vec![Attempt::Fail(DeployStep::Request, None, None)]));
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    let mut envelope = c.sent.lock().unwrap()[0].clone();
    let mut decoded = answer::decode(&envelope.answer).unwrap();
    decoded.body = AnswerBody::Failure {
        code: "provider_error".into(),
        step: Step::Start,
        machine_id: "m".repeat(255),
        image_id: "i".repeat(255),
    };
    envelope.answer = answer::encode(&decoded).unwrap();
    let summary = DeployResult::from_answer(&envelope, OPERATOR).unwrap();
    assert_eq!(
        summary.machine_id_sha256,
        Sha256::digest("m".repeat(255)).as_slice()
    );
    assert_eq!(
        summary.image_id_sha256,
        Sha256::digest("i".repeat(255)).as_slice()
    );
    assert!(summary.valid());
    for invalid in [
        DeployResult {
            attempt: 0,
            ..summary.clone()
        },
        DeployResult {
            kind: 2,
            ..summary.clone()
        },
        DeployResult {
            code: "bad\0padding".into(),
            ..summary.clone()
        },
        DeployResult {
            code: "x".repeat(33),
            ..summary.clone()
        },
        DeployResult {
            kind: 0,
            code: String::new(),
            ..summary.clone()
        },
    ] {
        assert!(!invalid.valid());
    }
    decoded.body = AnswerBody::Failure {
        code: "restarted".into(),
        step: Step::Request,
        machine_id: String::new(),
        image_id: String::new(),
    };
    envelope.answer = answer::encode(&decoded).unwrap();
    let summary = DeployResult::from_answer(&envelope, OPERATOR).unwrap();
    assert_eq!(summary.machine_id_sha256, Sha256::digest([]).as_slice());
    assert_eq!(summary.image_id_sha256, Sha256::digest([]).as_slice());
}
use crate::{Deployment, DeploymentInputs, MinerAttestation, MinerTransport, Release, TestOptions};
use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tee_miner_provider_api::{
    ConsolePlugin, ConsoleResources, DeployFailure, DeployProgress, DeployStep, KeyOrigin, Machine,
    Origins, PluginError, Profile, ProviderOperationResult, Session,
};
use zeroize::Zeroizing;

const RETRY: Duration = Duration::from_secs(600);
fn order(number: u64) -> DeployOrder {
    DeployOrder {
        order_contract: order_contract(),
        order: number,
        wallet: [0x39; 64],
        provider: "dummy".into(),
        release_id: Sha256::digest(IMAGE).into(),
    }
}

#[derive(Clone)]
pub(super) enum Attempt {
    Fail(DeployStep, Option<&'static str>, Option<&'static str>),
    UnknownCreate,
    TransportCreate,
    Success,
    SuccessOn(&'static str),
    Panic,
    PanicAt(DeployStep, Option<&'static str>, Option<&'static str>),
    /// The console accepts the order of this machine and then never answers again.
    Hang(&'static str),
}
#[derive(Default)]
pub(super) struct State {
    attempts: VecDeque<Attempt>,
    pub(super) calls: Vec<String>,
    pub(super) plans: Vec<Value>,
    labels: Vec<String>,
    list_delay: Option<Duration>,
    stop_locked: bool,
    selection_locked: bool,
    /// Simulated receipt delay or a halted guest after selection.
    console_step: Option<(Option<DeployStep>, Option<Duration>)>,
    pause_upload: bool,
    machines: Vec<String>,
    images: Vec<String>,
    labelled: BTreeMap<String, ConsoleResources>,
    operation_results: BTreeMap<String, Vec<ProviderOperationResult>>,
    lose_delete_response: bool,
    refuse_reuse: bool,
    fail_deletes: bool,
    fail_selection_read: bool,
    /// The status of a failed deletion instead of 503.
    deletion_status: Option<u16>,
    deployment_delay: Option<Duration>,
    active: usize,
    max_active: usize,
    target_case: Option<ReportCase>,
    /// The hosts of the deployed machines in order; the last one repeats.
    target_hosts: Vec<(Fixture, Fault)>,
    stop_fails: bool,
    /// The console accepts a stop and never confirms it.
    stop_hangs: bool,
    /// Receipt of the first stop, delayed by the console.
    stop_receipt: Option<Arc<tokio::sync::Notify>>,
    target_panics: bool,
    stop_panics: bool,
    fail_find: bool,
    omit_image: bool,
    expected_token: Option<Vec<u8>>,
    expected_find_token: Option<Vec<u8>>,
    /// When set, each deployment records its console token instead of checking it.
    deploy_tokens: Option<Vec<Vec<u8>>>,
    /// When set, the images of the account, the machine's own last: the console holds at most
    /// `IMAGE_LIMIT` of them and deletes none that the machine uses.
    stored_images: Option<Vec<String>>,
    /// When set, the image that each machine of one account runs: a deployment onto a machine
    /// stores its own image there, and the console deletes no image that a machine runs.
    machine_images: Option<BTreeMap<String, String>>,
    /// With `stored_images`: the machine was stopped and uses none of them.
    detached: bool,
    /// The image whose deletion fails.
    kept_image: Option<&'static str>,
    /// The resources whose deletion the console answers with this status.
    kept: BTreeMap<&'static str, u16>,
    /// The console accepts a deletion and still lists the resource.
    lingers: bool,
}
/// VPSBG refuses a further upload with status 422.
const IMAGE_LIMIT: usize = 5;
struct DummyConsole(Arc<Mutex<State>>);
#[async_trait]
impl ConsolePlugin for DummyConsole {
    fn name(&self) -> &'static str {
        "dummy"
    }
    fn adapter(&self) -> &'static [u8] {
        b"console double"
    }
    fn check_profile(&self, _: &Profile) -> Result<(), String> {
        Ok(())
    }
    async fn activate(
        &self,
        _: &Origins,
        _: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<(Session, Option<[u8; 32]>), PluginError> {
        Ok((
            Session {
                key_origin: KeyOrigin::Operator,
                key_id: None,
                state: Box::new(credential),
            },
            None,
        ))
    }
    async fn deploy(
        &self,
        _: &Origins,
        session: &Session,
        _: &[u8],
        plan: &Value,
        label: tee_miner_provider_api::OrderLabel<'_>,
        progress: &dyn DeployProgress,
    ) -> Result<Machine, DeployFailure> {
        let token = session
            .state
            .downcast_ref::<Zeroizing<Vec<u8>>>()
            .unwrap()
            .to_vec();
        let recorded = self
            .0
            .lock()
            .unwrap()
            .deploy_tokens
            .as_mut()
            .map(|tokens| tokens.push(token))
            .is_some();
        if !recorded {
            assert_session(&self.0, session);
        }
        let mut image_id = "456".to_owned();
        let action = {
            let mut guard = self.0.lock().unwrap();
            let s = &mut *guard;
            s.calls.push("deploy".into());
            let uploads = s.plans.len();
            let ordered = !matches!(
                s.attempts.front(),
                Some(Attempt::UnknownCreate | Attempt::Fail(DeployStep::Request, ..))
            );
            if let Some(running) = &mut s.machine_images {
                let machine = plan["server_id"].to_string();
                image_id = format!("{machine}-{uploads}");
                running.insert(machine, image_id.clone());
            }
            if let Some(stored) = s.stored_images.as_mut().filter(|_| ordered) {
                if stored.len() == IMAGE_LIMIT {
                    s.plans.push(plan.clone());
                    return Err(DeployFailure {
                        step: DeployStep::Upload,
                        error: PluginError::Provider(422),
                        machine_id: Some("123".into()),
                        image_id: None,
                    });
                }
                image_id = format!("image-{uploads}");
                stored.push(image_id.clone());
                s.detached = false;
            }
            s.plans.push(plan.clone());
            s.labels.push(label.digest.into());
            s.active += 1;
            s.max_active = s.max_active.max(s.active);
            s.attempts
                .pop_front()
                .expect("unexpected deployment attempt")
        };
        if std::mem::take(&mut self.0.lock().unwrap().pause_upload) {
            progress.changing();
            progress.record(DeployStep::Upload, Some("123"), Some(&image_id));
            return std::future::pending().await;
        }
        let delayed = self.0.lock().unwrap().console_step.take();
        if let Some((step, lasts)) = delayed {
            // As the VPSBG plugin reports: the image has a number only from its upload's answer.
            let image = matches!(step, Some(DeployStep::Start)).then(|| image_id.clone());
            if let Some(image) = &image {
                let mut state = self.0.lock().unwrap();
                let own = state.labelled.entry(label.digest.into()).or_default();
                own.image_ids.push(image.clone());
            }
            if let Some(step) = step {
                let machine = (step != DeployStep::Order).then_some("123");
                progress.record(step, machine, image.as_deref());
            }
            if step.is_some() {
                progress.changing();
            }
            if lasts.is_some() && !self.0.lock().unwrap().selection_locked {
                progress.exchanging(true);
            } else if lasts.is_some() {
                progress.accepted();
            } else {
                progress.finished();
            }
            match lasts {
                Some(lasts) => tokio::time::sleep(lasts).await,
                None => {
                    // The operation has settled but the guest never runs again.
                    while !progress.finish_requested() {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                }
            }
        }
        if let Some((step, _)) = delayed.filter(|_| progress.finish_requested()) {
            // A refused first inspection returns directly without any mutation receipt.
            if step.is_some() {
                progress.finished();
            }
            let image =
                matches!(step, Some(DeployStep::Start | DeployStep::Upload)).then_some(image_id);
            let mut s = self.0.lock().unwrap();
            s.active -= 1;
            let owned = s.labelled.entry(label.digest.into()).or_default();
            if plan.get("server_id").is_none() && step.is_some() {
                owned.machine_ids.push("123".into());
            }
            if let Some(id) = &image {
                owned.image_ids = vec![id.clone()];
            }
            let terminal_step = step.unwrap_or(DeployStep::Request);
            let machine = step.map(|_| "123");
            progress.record(terminal_step, machine, image.as_deref());
            return Err(DeployFailure {
                step: terminal_step,
                machine_id: machine.map(str::to_owned),
                image_id: image,
                error: PluginError::Provider(409),
            });
        }
        if std::mem::take(&mut self.0.lock().unwrap().fail_selection_read) {
            progress.record(DeployStep::Start, Some("123"), Some(&image_id));
            progress.changing();
            progress.accepted();
            tokio::time::sleep(Duration::from_secs(90)).await;
            self.0.lock().unwrap().active -= 1;
            return Err(DeployFailure {
                step: DeployStep::Start,
                machine_id: Some("123".into()),
                image_id: Some(image_id),
                error: PluginError::Provider(502),
            });
        }
        let delay = self.0.lock().unwrap().deployment_delay.take();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        tokio::task::yield_now().await;
        if let Attempt::Hang(machine) = action {
            self.0
                .lock()
                .unwrap()
                .labelled
                .entry(label.digest.into())
                .or_default()
                .machine_ids
                .push(machine.into());
            progress.changing();
            progress.record(DeployStep::Order, Some(machine), None);
            return std::future::pending().await;
        }
        self.0.lock().unwrap().active -= 1;
        let selected_machine = plan
            .get("server_id")
            .and_then(Value::as_u64)
            .map(|id| id.to_string())
            .unwrap_or_else(|| match &action {
                Attempt::SuccessOn(id) => (*id).into(),
                _ => "123".into(),
            });
        let (machine, image) = match &action {
            Attempt::Fail(_, machine, image) | Attempt::PanicAt(_, machine, image) => {
                (*machine, *image)
            }
            Attempt::Success | Attempt::SuccessOn(_) => {
                (Some(selected_machine.as_str()), Some(image_id.as_str()))
            }
            Attempt::Panic
            | Attempt::UnknownCreate
            | Attempt::TransportCreate
            | Attempt::Hang(_) => (None, None),
        };
        {
            let mut state = self.0.lock().unwrap();
            // The existing machine keeps its own name, which is no order label.
            let labelled = state.stored_images.is_none() && state.machine_images.is_none();
            let resources = state
                .labelled
                .entry(label.digest.into())
                .or_insert_with(|| ConsoleResources {
                    machine_ids: vec![],
                    image_ids: vec![],
                });
            if let Some(id) = machine.filter(|_| labelled) {
                if !resources.machine_ids.iter().any(|v| v == id) {
                    resources.machine_ids.push(id.into());
                }
            }
            if let Some(id) = image {
                if !resources.image_ids.iter().any(|v| v == id) {
                    resources.image_ids.push(id.into());
                }
            }
        }
        match action {
            Attempt::Fail(step, machine, image) => Err(DeployFailure {
                step,
                error: PluginError::Provider(503),
                machine_id: machine.map(str::to_owned),
                image_id: image.map(str::to_owned),
            }),
            Attempt::UnknownCreate => {
                progress.changing();
                progress.record(DeployStep::Order, None, None);
                Err(DeployFailure {
                    step: DeployStep::Order,
                    error: PluginError::Timeout,
                    machine_id: None,
                    image_id: None,
                })
            }
            Attempt::TransportCreate => Err(DeployFailure {
                step: DeployStep::Order,
                error: PluginError::Transport("provider transport failed".into()),
                machine_id: None,
                image_id: None,
            }),
            Attempt::Success | Attempt::SuccessOn(_) => Ok(Machine {
                machine_id: selected_machine,
                address: MACHINE_ADDRESS.into(),
                running: true,
                image_id: (!self.0.lock().unwrap().omit_image).then_some(image_id),
            }),
            Attempt::Panic => panic!("synthetic deployment panic"),
            Attempt::PanicAt(step, machine, image) => {
                progress.record(step, machine, image);
                panic!("synthetic deployment panic after receipt");
            }
            Attempt::Hang(_) => unreachable!("a hanging attempt never returns"),
        }
    }
    async fn inspect(&self, _: &Origins, _: &Session, id: &str) -> Result<Machine, PluginError> {
        let mut s = self.0.lock().unwrap();
        s.calls.push(format!("inspect:{id}"));
        Ok(Machine {
            machine_id: id.into(),
            address: MACHINE_ADDRESS.into(),
            running: true,
            image_id: match &s.stored_images {
                _ if s.machine_images.is_some() => {
                    s.machine_images.as_ref().unwrap().get(id).cloned()
                }
                Some(_) if s.detached => None,
                Some(stored) => stored.last().cloned(),
                None => Some("456".into()),
            },
        })
    }
    async fn check_reuse(
        &self,
        _: &Origins,
        session: &Session,
        id: &str,
    ) -> Result<(), PluginError> {
        assert_session(&self.0, session);
        let mut s = self.0.lock().unwrap();
        s.calls.push(format!("reuse:{id}"));
        if s.refuse_reuse || s.selection_locked {
            Err(PluginError::Provider(404))
        } else {
            Ok(())
        }
    }
    async fn stop_observed(
        &self,
        net: &Origins,
        session: &Session,
        id: &str,
        observer: &dyn DeployProgress,
    ) -> Result<(), PluginError> {
        observer.changing();
        if self.0.lock().unwrap().stop_locked {
            observer.accepted();
            if observer.finish_requested() {
                self.0.lock().unwrap().stop_locked = false;
                return Err(PluginError::Provider(409));
            }
        } else if self.0.lock().unwrap().stop_receipt.is_some() {
            observer.exchanging(true);
        }
        let result = self.stop(net, session, id).await;
        observer.exchanging(false);
        result
    }
    async fn stop(&self, _: &Origins, _: &Session, id: &str) -> Result<(), PluginError> {
        let receipt = self.0.lock().unwrap().stop_receipt.take();
        if let Some(receipt) = receipt {
            self.0.lock().unwrap().calls.push(format!("stopping:{id}"));
            receipt.notified().await;
        }
        if std::mem::take(&mut self.0.lock().unwrap().stop_locked) {
            tokio::time::sleep(Duration::from_secs(7200)).await;
        }
        if self.0.lock().unwrap().stop_hangs {
            self.0.lock().unwrap().calls.push(format!("stop:{id}"));
            return std::future::pending().await;
        }
        let mut s = self.0.lock().unwrap();
        s.calls.push(format!("stop:{id}"));
        let panics = s.stop_panics;
        let fails = s.stop_fails;
        s.detached = !fails;
        drop(s);
        if panics {
            panic!("synthetic shutdown panic");
        }
        if fails {
            Err(PluginError::Provider(503))
        } else {
            Ok(())
        }
    }
    async fn find(
        &self,
        _: &Origins,
        session: &Session,
        label: &str,
    ) -> Result<ConsoleResources, PluginError> {
        let expected = self.0.lock().unwrap().expected_find_token.clone();
        if let Some(expected) = expected {
            assert_eq!(
                session
                    .state
                    .downcast_ref::<Zeroizing<Vec<u8>>>()
                    .unwrap()
                    .as_slice(),
                expected
            );
        } else {
            assert_session(&self.0, session);
        }
        let delay = self.0.lock().unwrap().list_delay.take();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let mut s = self.0.lock().unwrap();
        s.calls.push(format!("find:{label}"));
        if s.fail_find {
            return Err(PluginError::Provider(503));
        }
        let mut resources = ConsoleResources {
            machine_ids: s.machines.clone(),
            image_ids: s.images.clone(),
        };
        if let Some(created) = s.labelled.get(label) {
            for id in &created.machine_ids {
                if !resources.machine_ids.contains(id) {
                    resources.machine_ids.push(id.clone());
                }
            }
            for id in &created.image_ids {
                if !resources.image_ids.contains(id) {
                    resources.image_ids.push(id.clone());
                }
            }
        }
        Ok(resources)
    }
    async fn order_operation_results(
        &self,
        _: &Origins,
        _: &Session,
        label: &str,
    ) -> Option<Vec<ProviderOperationResult>> {
        self.0.lock().unwrap().operation_results.get(label).cloned()
    }
    async fn delete_machine(
        &self,
        _: &Origins,
        session: &Session,
        id: &str,
    ) -> Result<(), PluginError> {
        deletion(&self.0, session, "machine", id)
    }
    async fn delete_image(
        &self,
        _: &Origins,
        session: &Session,
        id: &str,
    ) -> Result<(), PluginError> {
        deletion(&self.0, session, "image", id)
    }
}
fn deletion(
    state: &Mutex<State>,
    session: &Session,
    kind: &str,
    id: &str,
) -> Result<(), PluginError> {
    assert_session(state, session);
    let mut s = state.lock().unwrap();
    s.calls.push(format!("delete-{kind}:{id}"));
    if let Some(status) = s.kept.get(id) {
        return Err(PluginError::Provider(*status));
    }
    if s.lingers {
        return Ok(());
    }
    let attached = s.stored_images.as_ref().filter(|_| !s.detached);
    let attached = attached.and_then(|stored| stored.last());
    let running = s.machine_images.iter().flat_map(BTreeMap::values);
    let refused =
        attached.into_iter().chain(running).any(|image| image == id) || s.kept_image == Some(id);
    if s.fail_deletes || (kind == "image" && refused) {
        Err(PluginError::Provider(s.deletion_status.unwrap_or(503)))
    } else {
        if let Some(stored) = &mut s.stored_images {
            stored.retain(|image| kind != "image" || image != id);
        }
        if kind == "machine" {
            s.machines.retain(|v| v != id);
        } else {
            s.images.retain(|v| v != id);
        }
        for resources in s.labelled.values_mut() {
            if kind == "machine" {
                resources.machine_ids.retain(|v| v != id);
            } else {
                resources.image_ids.retain(|v| v != id);
            }
        }
        if s.lose_delete_response && kind == "image" {
            return Err(PluginError::Transport("provider transport failed".into()));
        }
        Ok(())
    }
}

fn assert_session(state: &Mutex<State>, session: &Session) {
    let expected = state
        .lock()
        .unwrap()
        .expected_token
        .clone()
        .unwrap_or_else(|| TOKEN.as_bytes().to_vec());
    assert!(
        session
            .state
            .downcast_ref::<Zeroizing<Vec<u8>>>()
            .unwrap()
            .as_slice()
            == expected,
        "resource operation used a different captured console account"
    );
}
struct Target(Arc<SyntheticSnp>, Arc<Mutex<State>>);
#[async_trait]
impl MinerTransport for Target {
    async fn attest(&self, address: &str, nonce: [u8; 32]) -> Result<MinerAttestation, String> {
        assert_eq!(address, MACHINE_ADDRESS);
        let (case, panics, host) = {
            let s = self.1.lock().unwrap();
            let machine = s.plans.len().saturating_sub(1);
            (
                s.target_case.unwrap_or(ReportCase::Good),
                s.target_panics,
                s.target_hosts
                    .get(machine)
                    .or(s.target_hosts.last())
                    .copied(),
            )
        };
        if panics {
            panic!("synthetic certification panic");
        }
        let mut response = self.0.response(nonce, ManifestVersion::V2, case);
        if let Some((fixture, fault)) = host {
            response.evidence = fixture.evidence(nonce, self.0.spki_hash, fault);
        }
        Ok(response)
    }
    async fn daughter_boot(&self, _: &str, _: [u8; 32]) -> Result<(Vec<u8>, Vec<u8>), String> {
        unreachable!("the module called a daughter")
    }
}
struct Chain {
    prime_live: AtomicBool,
    snapshot: Mutex<ChainSnapshot>,
    sent: Mutex<Vec<DeployAnswer>>,
    pause_replacement: AtomicBool,
    snapshot_seen: tokio::sync::Notify,
    answer_sent: tokio::sync::Notify,
    first_send_delay: Mutex<Option<Duration>>,
    fail_snapshot: AtomicBool,
    snapshot_count: std::sync::atomic::AtomicUsize,
    fail_wait: AtomicBool,
    wait_seen: tokio::sync::Notify,
    event: tokio::sync::Notify,
    /// The outcome of the next send, after it is recorded; `None` executes it.
    send_failure: Mutex<Option<crate::orders::SendFailure>>,
}
#[async_trait]
impl DeploymentChain for Chain {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        if self.pause_replacement.swap(false, Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        self.snapshot_count.fetch_add(1, Ordering::Relaxed);
        if self.fail_snapshot.load(Ordering::Relaxed) {
            self.snapshot_seen.notify_one();
            return Err("sentinel-secret-snapshot-must-never-appear".into());
        }
        let snapshot = self.snapshot.lock().unwrap().clone();
        self.snapshot_seen.notify_one();
        Ok(snapshot)
    }
    async fn next_event(&self) -> Result<(), String> {
        if self.fail_wait.load(Ordering::Relaxed) {
            self.wait_seen.notify_one();
            return Err("sentinel-secret-must-never-appear".into());
        }
        self.event.notified().await;
        Ok(())
    }
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        assert_eq!(target, chain_inputs().nitro_verifier);
        // TDA1, TDA2 and TDD1 carry the signing key after the magic; a V12 relay keeps the
        // original signature under the key in the original answer.
        VerifyingKey::from_bytes(&answer.answer[4..36].try_into().unwrap())
            .unwrap()
            .verify_strict(
                &Sha256::digest(&answer.answer),
                &Signature::from_bytes(&answer.answer_sig),
            )
            .unwrap();
        // The wallet's original W1 ingress nonce of the n-th send is n (G11).
        let nonce = {
            let mut sent = self.sent.lock().unwrap();
            sent.push(answer);
            sent.len() as u64
        };
        self.answer_sent.notify_one();
        if let Some(failure) = self.send_failure.lock().unwrap().take() {
            return Err(failure);
        }
        let delay = self.first_send_delay.lock().unwrap().take();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        Ok(Some(nonce))
    }
}
impl Chain {
    fn new(orders: Vec<DeployOrder>) -> Self {
        Self {
            prime_live: AtomicBool::new(true),
            snapshot: Mutex::new(ChainSnapshot {
                orders,
                registration_active: true,
                // D3: by default the earlier native history is read: complete with no answer.
                prior_sends: Some(vec![]),
                block_time: crate::orders::INGRESS_LIFETIME_S,
                ..Default::default()
            }),
            sent: Mutex::new(vec![]),
            pause_replacement: AtomicBool::new(false),
            snapshot_seen: tokio::sync::Notify::new(),
            answer_sent: tokio::sync::Notify::new(),
            first_send_delay: Mutex::new(None),
            fail_snapshot: AtomicBool::new(false),
            snapshot_count: std::sync::atomic::AtomicUsize::new(0),
            fail_wait: AtomicBool::new(false),
            wait_seen: tokio::sync::Notify::new(),
            event: tokio::sync::Notify::new(),
            send_failure: Mutex::new(None),
        }
    }
    fn recovery(orders: Vec<DeployOrder>) -> Self {
        let chain = Self::new(orders);
        chain.prime_live.store(false, Ordering::Relaxed);
        chain
    }
    fn acknowledge(&self) {
        self.snapshot.lock().unwrap().results = self
            .sent
            .lock()
            .unwrap()
            .iter()
            .map(|answer| DeployResult::from_answer(answer, OPERATOR).unwrap())
            .collect();
    }
    fn decoded(&self) -> Vec<answer::Answer> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|s| answer::decode(&s.answer).unwrap())
            .collect()
    }
}
pub(super) fn module(state: Arc<Mutex<State>>) -> Arc<Deployment> {
    let target = SyntheticSnp::new();
    let release = Sha256::digest(IMAGE).into();
    module_with(state, target.policy(release), target.collateral(), NOW)
}

/// `module` under another packaged policy and collateral, checked at `now_seconds`.
fn module_with(
    state: Arc<Mutex<State>>,
    policy: tee_miner_verifier::VerificationPolicy,
    collateral: tee_miner_verifier::Collateral,
    now_seconds: u64,
) -> Arc<Deployment> {
    let deployment = unbound_with(state, policy, collateral, now_seconds);
    let binding = binding_request(&owner(), &deployment.status());
    deployment
        .core
        .bind_owner(serde_json::from_value(binding).unwrap())
        .unwrap();
    deployment
}

/// `module` before its owner binding.
fn unbound(state: Arc<Mutex<State>>) -> Arc<Deployment> {
    let target = SyntheticSnp::new();
    let release = Sha256::digest(IMAGE).into();
    unbound_with(state, target.policy(release), target.collateral(), NOW)
}

fn unbound_with(
    state: Arc<Mutex<State>>,
    policy: tee_miner_verifier::VerificationPolicy,
    collateral: tee_miner_verifier::Collateral,
    now_seconds: u64,
) -> Arc<Deployment> {
    unbound_with_executables(state, policy, collateral, now_seconds, vec![])
}

/// `unbound_with` with the packaged verifier executables (K4, T §15).
fn unbound_with_executables(
    state: Arc<Mutex<State>>,
    policy: tee_miner_verifier::VerificationPolicy,
    collateral: tee_miner_verifier::Collateral,
    now_seconds: u64,
    verifier_executables: Vec<Vec<u8>>,
) -> Arc<Deployment> {
    unbound_with_plan(
        state,
        policy,
        collateral,
        now_seconds,
        verifier_executables,
        json!({"name":"packaged-default"}),
    )
}

/// `unbound_with_executables` whose console profile has this default plan.
fn unbound_with_plan(
    state: Arc<Mutex<State>>,
    policy: tee_miner_verifier::VerificationPolicy,
    collateral: tee_miner_verifier::Collateral,
    now_seconds: u64,
    verifier_executables: Vec<Vec<u8>>,
    plan: Value,
) -> Arc<Deployment> {
    unbound_with_plans(
        state,
        policy,
        collateral,
        now_seconds,
        verifier_executables,
        &[("dummy", plan)],
    )
}

/// `unbound_with_executables` with a console profile of this name for each default plan.
fn unbound_with_plans(
    state: Arc<Mutex<State>>,
    policy: tee_miner_verifier::VerificationPolicy,
    collateral: tee_miner_verifier::Collateral,
    now_seconds: u64,
    verifier_executables: Vec<Vec<u8>>,
    plans: &[(&str, Value)],
) -> Arc<Deployment> {
    let profiles: serde_json::Map<_, _> = plans
        .iter()
        .map(|(name, plan)| {
            let origins = json!({"api":"https://dummy.invalid"});
            let profile = json!({"plugin":"dummy","origins":origins,"params":{"plan":plan}});
            (name.to_string(), profile)
        })
        .collect();
    let target = Arc::new(SyntheticSnp::new());
    let release = Sha256::digest(IMAGE).into();
    let deployment = Deployment::new_for_test(
        DeploymentInputs {
            profiles_json: serde_json::to_vec(&json!({"v":1,"profiles":profiles})).unwrap(),
            releases: vec![Release {
                release_id: release,
                image: IMAGE.to_vec(),
            }],
            daughters: vec![],
            policy,
            collateral: vec![collateral],
            module_release_id: [0x71; 32],
            verifier_executables,
        },
        vec![Box::new(DummyConsole(state.clone()))],
        Arc::new(FixtureAttestor::default()),
        Arc::new(Target(target, state)),
        Origins::new,
        TestOptions {
            origins_client: reqwest::Client::builder().no_proxy().build().unwrap(),
            nonces: vec![[0x55; 32]; 64],
            now_seconds,
            first_try: Duration::ZERO,
            poll_interval: Duration::from_secs(10),
        },
    )
    .unwrap();
    for provider in deployment.providers.values() {
        *provider.session.write().unwrap() = Some(Arc::new(Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(Zeroizing::new(TOKEN.as_bytes().to_vec())),
        }));
    }
    deployment
}

/// Test builds: `module` whose console profile pins existing machine 123.
#[cfg(feature = "test-certificates")]
pub(super) fn pinned_module(state: Arc<Mutex<State>>) -> Arc<Deployment> {
    pinned_modules(state, &[("dummy", 123)])
}

/// Test builds: `module` with a console profile for each of these pinned existing machines.
#[cfg(feature = "test-certificates")]
fn pinned_modules(state: Arc<Mutex<State>>, machines: &[(&str, u64)]) -> Arc<Deployment> {
    let target = SyntheticSnp::new();
    let release = Sha256::digest(IMAGE).into();
    let plans: Vec<_> = machines
        .iter()
        .map(|(name, id)| (*name, json!({"server_id":id})))
        .collect();
    let deployment = unbound_with_plans(
        state,
        target.policy(release),
        target.collateral(),
        NOW,
        vec![],
        &plans,
    );
    let binding = binding_request(&owner(), &deployment.status());
    deployment
        .core
        .bind_owner(serde_json::from_value(binding).unwrap())
        .unwrap();
    deployment
}

/// Test builds, owner value 2026-12-16: an order that comes less than
/// `MACHINE_INTERVAL` after the last deployment attempt onto the pinned
/// existing machine makes no console request and sends no answer; it stays open
/// (D4) and deploys once the interval has passed.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_second_profile_of_the_same_pinned_machine_waits_for_its_turn() {
    use crate::orders::MACHINE_INTERVAL;
    let s = state(vec![Attempt::Success, Attempt::Success]);
    let m = pinned_modules(s.clone(), &[("dummy", 123), ("alias", 123)]);
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans, [json!({"server_id":123})]);
    assert_eq!(c.decoded().len(), 1);
    let calls = s.lock().unwrap().calls.len();
    c.snapshot.lock().unwrap().orders.push(DeployOrder {
        provider: "alias".into(),
        ..order(2)
    });
    for wait in [Duration::ZERO, MACHINE_INTERVAL - Duration::from_secs(1)] {
        tokio::time::advance(wait).await;
        step(&m, &c).await;
        assert_eq!(
            s.lock().unwrap().calls.len(),
            calls,
            "an order within the interval reached the console"
        );
        assert_eq!(
            c.decoded().len(),
            1,
            "an order within the interval was answered"
        );
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    step(&m, &c).await;
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[1].order, 2);
    assert!(matches!(decoded[1].body, AnswerBody::Success { .. }));
    assert_eq!(s.lock().unwrap().plans.len(), 2);
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_pinned_machine_takes_one_deployment_attempt_per_interval() {
    use crate::orders::MACHINE_INTERVAL;
    let s = state(vec![Attempt::Success, Attempt::Success]);
    let m = pinned_module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans, [json!({"server_id":123})]);
    assert_eq!(c.decoded().len(), 1);
    let calls = s.lock().unwrap().calls.len();
    c.snapshot.lock().unwrap().orders.push(order(2));
    for wait in [Duration::ZERO, MACHINE_INTERVAL - Duration::from_secs(1)] {
        tokio::time::advance(wait).await;
        step(&m, &c).await;
        assert_eq!(
            s.lock().unwrap().calls.len(),
            calls,
            "an order within the interval reached the console"
        );
        assert_eq!(
            c.decoded().len(),
            1,
            "an order within the interval was answered"
        );
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    step(&m, &c).await;
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[1].order, 2);
    assert!(matches!(decoded[1].body, AnswerBody::Success { .. }));
    assert_eq!(s.lock().unwrap().plans.len(), 2);
}

/// Test builds, owner decision of 2026-12-23: a delivered miner keeps the pinned machine for one
/// whole interval from its delivery, however long its installation took.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_delivered_miner_keeps_the_pinned_machine_for_an_interval_from_its_delivery() {
    use crate::orders::MACHINE_INTERVAL;
    const INSTALLATION: Duration = Duration::from_secs(4 * 60);
    let s = state(vec![Attempt::Success; 2]);
    s.lock().unwrap().deployment_delay = Some(INSTALLATION);
    let m = pinned_module(s.clone());
    m.on_network.store(true, Ordering::Relaxed);
    let c = Chain::new(vec![order(1), order(2)]);
    let began = tokio::time::Instant::now();
    step(&m, &c).await;
    assert_eq!(began.elapsed(), INSTALLATION);
    assert!(matches!(c.decoded()[0].body, AnswerBody::Success { .. }));
    c.acknowledge();
    for (wait, plans) in [
        (MACHINE_INTERVAL - Duration::from_secs(1), 1),
        (Duration::from_secs(1), 2),
    ] {
        tokio::time::advance(wait).await;
        step(&m, &c).await;
        assert_eq!(s.lock().unwrap().plans.len(), plans, "{wait:?}");
    }
    let answer = c.decoded().pop().unwrap();
    assert_eq!(answer.order, 2);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
}

/// Test builds: a signed delivery that the network never executed is not sent once another miner
/// order has the machine; its attempt ends as a failure and the order stays open (D4).
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_unexecuted_miner_delivery_ends_as_a_failure_once_the_machine_moved_on() {
    let s = state(vec![Attempt::Success; 2]);
    let m = pinned_module(s);
    let c = Chain::new(vec![order(1)]);
    for wait in [Duration::ZERO, crate::orders::MACHINE_INTERVAL] {
        *c.send_failure.lock().unwrap() = Some(crate::orders::SendFailure::NotExecuted(
            "MESSAGE_REJECTED".into(),
        ));
        tokio::time::advance(wait).await;
        step(&m, &c).await;
        c.snapshot.lock().unwrap().orders = vec![order(1), order(2)];
    }
    step(&m, &c).await;
    step(&m, &c).await;
    let answers = c.decoded();
    let sent: Vec<_> = answers.iter().map(|a| (a.order, a.attempt)).collect();
    assert_eq!(sent, [(1, 1), (1, 1), (2, 1), (1, 1)]);
    assert!(matches!(answers[2].body, AnswerBody::Success { .. }));
    assert!(
        matches!(&answers[3].body, AnswerBody::Failure { code, step: Step::Certify, machine_id, .. }
            if code == "provider_timeout" && machine_id == "123")
    );
}

/// Test builds (`deploy/nitro/README.md`): after a restart, which leaves the start of the earlier
/// attempt unknown, a delivered miner keeps the pinned machine for one interval more.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn after_a_restart_a_delivered_miner_keeps_the_pinned_machine_until_the_interval() {
    use crate::orders::MACHINE_INTERVAL;
    let s = state(vec![Attempt::Success; 2]);
    let module = || {
        let m = pinned_module(s.clone());
        m.on_network.store(true, Ordering::Relaxed);
        m
    };
    let c = Chain::new(vec![order(1)]);
    step(&module(), &c).await;
    c.acknowledge();
    c.snapshot.lock().unwrap().orders.push(order(2));
    c.prime_live.store(false, Ordering::Relaxed);
    let m = module();
    for (wait, plans) in [
        (Duration::ZERO, 1),
        (RETRY, 1),
        (MACHINE_INTERVAL - RETRY - Duration::from_secs(1), 1),
        (Duration::from_secs(1), 2),
    ] {
        tokio::time::advance(wait).await;
        step(&m, &c).await;
        c.acknowledge();
        assert_eq!(s.lock().unwrap().plans.len(), plans, "{wait:?}");
    }
    let answer = c.decoded().pop().unwrap();
    assert_eq!(answer.order, 2);
    assert!(matches!(answer.body, AnswerBody::Success { .. }));
}

/// Test builds: each pinned machine serves only the orders of its own provider and has its own
/// interval. A machine that gets no further order keeps its miner, also after a restart.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn pinned_machines_of_three_providers_stay_apart() {
    use crate::orders::MACHINE_INTERVAL;
    let shared = ["124", "123", "124", "123"].map(Attempt::SuccessOn);
    let own = [Attempt::SuccessOn("123"), Attempt::SuccessOn("125")];
    let s = state(own.into_iter().chain(shared).collect());
    let module = || {
        let m = pinned_modules(
            s.clone(),
            &[("shared", 123), ("sandbox", 124), ("own", 125)],
        );
        m.on_network.store(true, Ordering::Relaxed);
        m
    };
    let on = |number, provider: &str| DeployOrder {
        provider: provider.into(),
        ..order(number)
    };
    let plans = || {
        let s = s.lock().unwrap();
        let ids = s.plans.iter().map(|plan| plan["server_id"].as_u64());
        ids.map(Option::unwrap).collect::<Vec<_>>()
    };
    let c = Chain::new(vec![on(1, "shared")]);
    let m = module();
    step(&m, &c).await;
    c.acknowledge();
    // The interval of the shared machine does not hold the other provider's order.
    c.snapshot.lock().unwrap().orders.push(on(2, "own"));
    step(&m, &c).await;
    c.acknowledge();
    assert_eq!(plans(), [123, 125]);
    let later = [on(3, "sandbox"), on(4, "shared"), on(5, "sandbox")];
    c.snapshot.lock().unwrap().orders.extend(later);
    for m in [m, module()] {
        for _ in 0..4 {
            step(&m, &c).await;
            c.acknowledge();
            tokio::time::advance(MACHINE_INTERVAL).await;
        }
        c.prime_live.store(false, Ordering::Relaxed);
        let mut orders = c.snapshot.lock().unwrap();
        if orders.orders.len() == 5 {
            orders.orders.push(on(6, "shared"));
        }
    }
    let mut others = plans().split_off(2);
    others.sort_unstable();
    assert_eq!(others, [123, 123, 124, 124]);
    // Only its own attempt looked at the machine; nothing stopped or deleted it.
    let calls = s.lock().unwrap().calls.clone();
    let own: Vec<_> = calls.iter().filter(|c| c.ends_with(":125")).collect();
    assert_eq!(own, ["inspect:125"], "{calls:?}");
}

/// Test builds: takes order `number` onto the pinned machine at its first attempt, records the
/// answer and lets the interval pass; returns the console lookups of the attempt.
#[cfg(feature = "test-certificates")]
async fn deliver_pinned(m: &Deployment, c: &Chain, s: &Mutex<State>, number: u64) -> usize {
    let finds = || {
        let s = s.lock().unwrap();
        s.calls.iter().filter(|c| c.starts_with("find:")).count()
    };
    let before = finds();
    c.snapshot.lock().unwrap().orders.push(order(number));
    step(m, c).await;
    let answer = c.decoded().pop().unwrap();
    assert_eq!((answer.order, answer.attempt), (number, 1));
    assert!(
        matches!(answer.body, AnswerBody::Success { .. }),
        "order {number} failed: {:?}",
        answer.body
    );
    c.acknowledge();
    tokio::time::advance(crate::orders::MACHINE_INTERVAL).await;
    finds() - before
}

/// Reconstruct both queues before either worker starts. An unanswered order
/// on another profile is protected even before its first local attempt.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn image_cleanup_needs_the_complete_view_after_restart() {
    let m = pinned_module(state(vec![]));
    let inputs = chain_inputs();
    let mut second = order(2);
    second.provider = "sandbox".into();
    let chain = Chain::new(vec![order(1), second]);
    assert!(m.reclaimable_order_labels(&inputs).is_none());
    {
        let mut view = chain.snapshot.lock().unwrap();
        view.operator = Some(OPERATOR);
        view.challenge_s = Some(10);
        view.prior_sends = None;
    }
    m.read_view(&chain, &inputs).await.unwrap().unwrap();
    assert!(m.reclaimable_order_labels(&inputs).is_none());
    chain.snapshot.lock().unwrap().prior_sends = Some(vec![]);
    m.read_view(&chain, &inputs).await.unwrap().unwrap();
    assert_eq!(m.reclaimable_order_labels(&inputs), Some(vec![]));
    chain.fail_snapshot.store(true, Ordering::Relaxed);
    assert!(m.read_view(&chain, &inputs).await.is_err());
    assert!(m.reclaimable_order_labels(&inputs).is_none());
}
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn delivered_label_is_reclaimable_while_the_next_profile_is_open() {
    let console = state(vec![Attempt::Success]);
    let m = pinned_module(console.clone());
    let c = Chain::new(vec![]);
    let inputs = chain_inputs();
    deliver_pinned(&m, &c, &console, 1).await;
    let mut second = order(2);
    second.provider = "sandbox".into();
    {
        let mut next = c.snapshot.lock().unwrap();
        next.orders.push(second);
        next.operator = Some(OPERATOR);
        next.challenge_s = Some(10);
        next.block_height += 1;
        next.block_time += crate::orders::MACHINE_INTERVAL.as_secs();
    }
    m.read_view(&c, &inputs).await.unwrap().unwrap();
    assert_eq!(
        m.reclaimable_order_labels(&inputs),
        Some(vec![crate::orders::order_label(&order_contract(), 1)])
    );
}

/// Test builds: each deployment onto the pinned existing machine leaves the image that the
/// machine had before unused, and the console holds at most five images. The module deletes
/// the unused images of its other orders and no other image, and the number of its console
/// lookups does not grow with the number of orders.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn orders_onto_a_pinned_machine_do_not_fill_the_console_with_images() {
    let s = state(vec![Attempt::Success; 20]);
    s.lock().unwrap().stored_images = Some(vec!["foreign".into()]);
    let m = pinned_module(s.clone());
    let c = Chain::new(vec![]);
    for number in 1..=20 {
        let finds = deliver_pinned(&m, &c, &s, number).await;
        // The order itself, the image in use, the one before it and the first cleaned order.
        assert!(finds <= 4, "order {number}: {finds} lookups");
    }
    let s = s.lock().unwrap();
    assert_eq!(
        s.stored_images.as_deref().unwrap(),
        ["foreign", "image-18", "image-19"]
    );
    assert!(!s.calls.iter().any(|call| call == "delete-image:foreign"));
    assert!(!s.calls.iter().any(|c| c.starts_with("delete-machine")));
}

/// Test builds: an image whose deletion failed is deleted before a later order, also when the
/// image of a newer order could be deleted meanwhile.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_later_order_deletes_the_image_whose_deletion_failed() {
    let s = state(vec![Attempt::Success; 6]);
    s.lock().unwrap().stored_images = Some(vec![]);
    let m = pinned_module(s.clone());
    let c = Chain::new(vec![]);
    for number in 1..=6 {
        s.lock().unwrap().kept_image = (number < 6).then_some("image-1");
        deliver_pinned(&m, &c, &s, number).await;
        if number == 5 {
            assert_eq!(
                s.lock().unwrap().stored_images.as_deref().unwrap(),
                ["image-1", "image-2", "image-3", "image-4"]
            );
        }
    }
    assert_eq!(
        s.lock().unwrap().stored_images.as_deref().unwrap(),
        ["image-4", "image-5"]
    );
}

/// Test builds: an order that finds the console full of the module's unused images succeeds
/// at its first attempt.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_order_that_finds_a_full_console_succeeds_at_its_first_attempt() {
    let s = state(vec![Attempt::Success; 6]);
    s.lock().unwrap().stored_images = Some(vec![]);
    s.lock().unwrap().fail_deletes = true;
    let m = pinned_module(s.clone());
    let c = Chain::new(vec![]);
    for number in 1..=IMAGE_LIMIT as u64 {
        deliver_pinned(&m, &c, &s, number).await;
    }
    let stored = s.lock().unwrap().stored_images.clone().unwrap();
    assert_eq!(stored.len(), IMAGE_LIMIT);
    s.lock().unwrap().fail_deletes = false;
    deliver_pinned(&m, &c, &s, 6).await;
}

/// The process regression starts before the operator activates its dummy session.
async fn prime_live(module: &Deployment, chain: &Chain) {
    if chain.prime_live.swap(false, Ordering::Relaxed) {
        let orders = std::mem::take(&mut chain.snapshot.lock().unwrap().orders);
        module.process_chain(chain, &chain_inputs()).await.unwrap();
        chain.snapshot.lock().unwrap().orders = orders;
    }
}
async fn step(module: &Deployment, chain: &Chain) {
    prime_live(module, chain).await;
    module.process_chain(chain, &chain_inputs()).await.unwrap();
}
pub(super) fn state(attempts: Vec<Attempt>) -> Arc<Mutex<State>> {
    Arc::new(Mutex::new(State {
        attempts: attempts.into(),
        ..State::default()
    }))
}

#[tokio::test]
async fn runtime_starts_order_worker_and_cancels_it_immediately_on_shutdown() {
    let deployment = module(state(vec![Attempt::Success]));
    let chain = Arc::new(Chain::recovery(vec![order(1)]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(crate::runtime::serve_orders(
        deployment.clone(),
        listener,
        chain.clone(),
        chain_inputs(),
        async {
            let _ = shutdown.await;
        },
    ));
    tokio::time::timeout(Duration::from_secs(5), chain.answer_sent.notified())
        .await
        .unwrap();
    assert_eq!(chain.decoded()[0].attempt, 1);
    assert!(
        matches!(&chain.decoded()[0].body, AnswerBody::Failure {code, ..} if code == "restarted")
    );
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        Arc::strong_count(&deployment),
        1,
        "shutdown drops the worker instead of detaching it"
    );
    assert_eq!(Arc::strong_count(&chain), 1);
}

#[test]
fn the_order_contract_has_the_k1_address_of_its_operator() {
    // Computed from the K1 table with the BLAKE3 of tests/e2e/stand_flow.py.
    for (operator, account) in [
        (
            OPERATOR,
            "133253a168d25f2b0fb5751b3e6121a76536883639940c425840afc2994f3fed",
        ),
        (
            [0x34; 32],
            "84a7786b181b70d8914ece8a5eecc886219fb27c560ed3a257cb993259973930",
        ),
    ] {
        let address = chain_inputs().order_contract(&operator);
        assert_eq!(hex::encode(address), "49".repeat(32) + account);
    }
}

#[test]
fn the_deploy_answer_body_is_the_72_byte_stamp_room_then_only_the_answer_and_its_signature() {
    let envelope = DeployAnswer {
        nitro_verifier: [0x21; 64],
        answer: b"TDA1".to_vec(),
        answer_sig: [0x25; 64],
        relay: None,
    };
    let body = envelope.body();
    assert_eq!(body[..72], [0; 72]);
    assert_eq!(body[72..76], [0xa5, 0, 0, 0]);
    assert_eq!(body.len(), 76 + 165);
    assert_eq!(
        serde_json::from_slice::<Value>(&body[76..]).unwrap(),
        json!({"answer":"54444131","answer_sig":"25".repeat(64)}),
        "M V12: no outer order, wallet or module_pubkey"
    );
}

#[tokio::test(start_paused = true)]
async fn an_unbound_module_takes_no_order_and_its_binding_wakes_the_worker() {
    let console = state(vec![Attempt::Success]);
    let deployment = unbound(console.clone());
    let chain = Arc::new(Chain::recovery(vec![order(1)]));
    let worker = tokio::spawn(deployment.clone().run_orders(chain.clone(), chain_inputs()));
    settle().await;
    chain.snapshot.lock().unwrap().orders.push(order(2));
    chain.event.notify_one();
    settle().await;
    assert!(console.lock().unwrap().calls.is_empty());
    assert!(chain.sent.lock().unwrap().is_empty());
    let request = axum::http::Request::builder()
        .header("content-type", "application/json")
        .body(
            binding_request(&owner(), &deployment.status())
                .to_string()
                .into(),
        )
        .unwrap();
    let bound = crate::bind_owner(axum::extract::State(deployment), request).await;
    assert!(bound.is_ok());
    settle().await;
    worker.abort();
    let answers = chain.decoded();
    assert_eq!(answers.len(), 2);
    // Only the order of the module's first view is a startup order.
    assert_eq!(answers[0].order, 1);
    assert!(matches!(&answers[0].body, AnswerBody::Failure { code, .. } if code == "restarted"));
    assert_eq!(answers[1].order, 2);
    assert!(matches!(&answers[1].body, AnswerBody::Success { .. }));
}

#[tokio::test(start_paused = true)]
async fn only_open_orders_of_the_operators_contract_start_and_attempts_are_serialized() {
    let s = state(vec![Attempt::Success]);
    let m = module(s.clone());
    let c = Chain::new(vec![]);
    step(&m, &c).await;
    assert!(s.lock().unwrap().plans.is_empty());
    let mut foreign = order(9);
    foreign.order_contract = chain_inputs().order_contract(&[0x34; 32]);
    c.snapshot.lock().unwrap().orders = vec![foreign, order(1)];
    step(&m, &c).await;
    assert_eq!(
        s.lock().unwrap().plans,
        vec![json!({"name":"packaged-default"})]
    );
    assert_eq!(
        s.lock().unwrap().labels,
        vec![crate::orders::order_label(&order_contract(), 1)]
    );
    assert_eq!(s.lock().unwrap().max_active, 1);
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    assert_eq!(c.sent.lock().unwrap().len(), 1);
}

/// EP-01 at the application consumer, M D1/D2: a proved `deploy.order` event that the relay
/// delivers again, in the same read or a later one, is still one open order with one attempt and
/// one answer; a later read that omits events, here the success `deploy.result`, reopens
/// nothing: no new attempt and no new answer.
#[tokio::test(start_paused = true)]
async fn ep01_a_replayed_order_event_is_one_attempt_and_an_omitting_read_reopens_nothing() {
    let s = state(vec![Attempt::Success, Attempt::Success]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1), order(1)]);
    c.snapshot.lock().unwrap().event_count = 2;
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1, "one attempt");
    assert_eq!(c.sent.lock().unwrap().len(), 1, "one answer");
    {
        let mut view = c.snapshot.lock().unwrap();
        view.orders.push(order(1));
        view.event_count = 3;
    }
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1, "a replay in a later read");
    assert_eq!(c.sent.lock().unwrap().len(), 1, "a replay in a later read");
    c.acknowledge();
    c.snapshot.lock().unwrap().event_count = 4;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    {
        let mut view = c.snapshot.lock().unwrap();
        view.results.clear();
        view.event_count = 3;
    }
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1, "the omitting read");
    assert_eq!(c.sent.lock().unwrap().len(), 1, "the omitting read");
}

/// EP-01 at the application consumer, M D1: an unknown observation, a chain read that fails, is
/// no order even after an accepted view: no attempt and no answer; the next proved read starts
/// the order's one attempt.
#[tokio::test(start_paused = true)]
async fn ep01_a_failed_read_is_no_order_and_the_next_proved_read_starts_it() {
    let s = state(vec![Attempt::Success]);
    let m = module(s.clone());
    let c = Chain::new(vec![]);
    step(&m, &c).await;
    c.fail_snapshot.store(true, Ordering::Relaxed);
    {
        let mut view = c.snapshot.lock().unwrap();
        view.orders = vec![order(1)];
        view.event_count = 1;
    }
    assert!(m.process_chain(&c, &chain_inputs()).await.is_err());
    assert!(s.lock().unwrap().plans.is_empty(), "no attempt");
    assert!(c.sent.lock().unwrap().is_empty(), "no answer");
    c.fail_snapshot.store(false, Ordering::Relaxed);
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    assert_eq!(c.sent.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_bound_module_keeps_only_the_orders_of_its_operators_contract() {
    let foreign = |numbers: std::ops::Range<u64>| {
        numbers.map(|number| DeployOrder {
            order_contract: chain_inputs().order_contract(&[0x34; 32]),
            ..order(number)
        })
    };
    let m = unbound(state(vec![]));
    let c = Chain::recovery(foreign(0..1000).chain([order(1)]).collect());
    c.snapshot.lock().unwrap().event_count = 1;
    step(&m, &c).await;
    let binding = binding_request(&owner(), &m.status());
    m.core
        .bind_owner(serde_json::from_value(binding).unwrap())
        .unwrap();
    // A read with fewer events leaves the view of before the binding in use.
    c.snapshot.lock().unwrap().event_count = 0;
    step(&m, &c).await;
    assert_eq!(m.kept_orders().await.0, 1);
    c.snapshot.lock().unwrap().event_count = 1;
    for later in [foreign(0..0), foreign(1000..2000)] {
        c.snapshot.lock().unwrap().orders.extend(later);
        step(&m, &c).await;
        assert_eq!(m.kept_orders().await, (1, 1));
    }
    let answers = c.decoded();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].order, 1);
    assert!(matches!(&answers[0].body, AnswerBody::Failure { code, .. } if code == "restarted"));
}

#[tokio::test(start_paused = true)]
async fn answer_retry_waits_for_registration_and_reuses_exact_bytes_until_matching_result() {
    let s = state(vec![Attempt::Success]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    // D3: silence never resends, however long.
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    // D4: a proved `not_active` refusal (G11) resends only with current registration.
    c.snapshot.lock().unwrap().answer_refusals = vec![(1, NOT_ACTIVE)];
    c.snapshot.lock().unwrap().registration_active = false;
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    c.snapshot.lock().unwrap().registration_active = true;
    step(&m, &c).await;
    {
        let sent = c.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].answer, sent[1].answer);
        assert_eq!(sent[0].answer_sig, sent[1].answer_sig);
    }
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(c.sent.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn failure_result_and_full_retry_interval_are_required_before_reuse_and_old_image_cleanup() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Start, Some("123"), Some("455")),
        Attempt::Success,
    ]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(
        s.lock().unwrap().plans.len(),
        1,
        "no failure result means no next attempt"
    );
    c.acknowledge();
    step(&m, &c).await;
    let state = s.lock().unwrap();
    assert_eq!(state.plans.len(), 2);
    assert_eq!(state.plans[0], json!({"name":"packaged-default"}));
    assert_eq!(state.plans[1], json!({"server_id":123}));
    let label = crate::orders::order_label(&order_contract(), 1);
    assert_eq!(state.labels, [label.clone(), label.clone()]);
    let first = state.calls.iter().position(|s| s == "deploy").unwrap();
    let found = state
        .calls
        .iter()
        .rposition(|s| s == &format!("find:{label}"))
        .unwrap();
    let reused = state.calls.iter().position(|s| s == "reuse:123").unwrap();
    let deleted = state
        .calls
        .iter()
        .position(|s| s == "delete-image:455")
        .unwrap();
    let second = state.calls.iter().rposition(|s| s == "deploy").unwrap();
    assert!(first < found && found < reused && reused < deleted && deleted < second);
    assert!(!state.calls.iter().any(|s| s == "delete-machine:123"));
    drop(state);
    let decoded = c.decoded();
    assert_eq!(decoded.last().unwrap().attempt, 2);
    assert!(matches!(
        decoded.last().unwrap().body,
        AnswerBody::Success { .. }
    ));
}

/// Technical section 22.6, required coverage: a refusal before any console
/// mutation answers step `request` without IDs, also when the attempt was
/// planned onto the existing machine that the previous attempt named.
#[tokio::test(start_paused = true)]
async fn refused_existing_machine_answers_request_without_ids() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Start, Some("123"), Some("455")),
        Attempt::Fail(DeployStep::Request, None, None),
    ]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans[1], json!({"server_id":123}));
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[1].attempt, 2);
    assert!(
        matches!(&decoded[1].body,AnswerBody::Failure{code,step:Step::Request,machine_id,image_id} if code=="provider_error"&&machine_id.is_empty()&&image_id.is_empty()),
        "{:?}",
        decoded[1].body
    );
}

#[tokio::test(start_paused = true)]
async fn refused_machine_is_deleted_and_a_fresh_machine_uses_the_packaged_plan() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Upload, Some("123"), None),
        Attempt::Success,
    ]);
    s.lock().unwrap().refuse_reuse = true;
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    c.acknowledge();
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    step(&m, &c).await;
    let state = s.lock().unwrap();
    assert_eq!(state.plans[0], state.plans[1]);
    assert!(state.calls.contains(&"delete-machine:123".into()));
}

#[tokio::test(start_paused = true)]
async fn panic_before_mutation_answers_internal_request_once() {
    let s = state(vec![Attempt::Panic]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    let answers = c.decoded();
    assert_eq!(answers.len(), 1);
    assert!(
        matches!(&answers[0].body,AnswerBody::Failure{code,step:Step::Request,machine_id,image_id} if code=="internal"&&machine_id.is_empty()&&image_id.is_empty())
    );
}

#[tokio::test(start_paused = true)]
async fn restart_answers_unanswered_attempt_including_no_labelled_resource_at_request() {
    for (machines, images, expected) in [
        (vec![], vec![], Some(Step::Request)),
        (vec!["123"], vec![], Some(Step::Upload)),
        (vec!["123"], vec!["455"], Some(Step::Start)),
    ] {
        let s = state(vec![Attempt::Fail(DeployStep::Request, None, None)]);
        {
            let mut state = s.lock().unwrap();
            state.machines = machines.iter().map(|s| s.to_string()).collect();
            state.images = images.iter().map(|s| s.to_string()).collect();
        }
        let m = module(s);
        let c = Chain::recovery(vec![order(1)]);
        step(&m, &c).await;
        let decoded = c.decoded();
        if let Some(expected) = expected {
            assert!(
                matches!(&decoded[0].body,AnswerBody::Failure{code,step,..} if code=="restarted"&&*step==expected)
            );
            assert_eq!(decoded[0].attempt, 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn success_restart_discovers_all_deletions_and_preserves_delivered_resources() {
    let old_state = state(vec![Attempt::Success]);
    let old = module(old_state);
    let c = Chain::new(vec![order(1)]);
    step(&old, &c).await;
    let mut success = c.sent.lock().unwrap()[0].clone();
    let mut decoded = answer::decode(&success.answer).unwrap();
    decoded.delete_failures = vec![DeleteFailure {
        resource: Resource::Image,
        resource_id: "455".into(),
    }];
    success.answer = answer::encode(&decoded).unwrap();
    success.answer_sig = hex::decode(
        old.core
            .sign_digest(&Sha256::digest(&success.answer).into()),
    )
    .unwrap()
    .try_into()
    .unwrap();
    c.snapshot.lock().unwrap().results =
        vec![DeployResult::from_answer(&success, OPERATOR).unwrap()];
    c.sent.lock().unwrap().clear();
    let s = state(vec![]);
    {
        let mut state = s.lock().unwrap();
        state.machines = vec!["123".into()];
        state.images = vec!["455".into(), "456".into(), "unlisted".into()];
    }
    let restarted = module(s.clone());
    step(&restarted, &c).await;
    tokio::time::advance(RETRY).await;
    step(&restarted, &c).await;
    let calls = s.lock().unwrap().calls.clone();
    assert!(calls.contains(&"delete-image:455".into()));
    assert!(calls.contains(&"delete-image:unlisted".into()));
    assert!(calls.iter().any(|s| s.starts_with("find:")));
    assert!(!calls
        .iter()
        .any(|s| s == "delete-machine:123" || s == "delete-image:456" || s == "deploy"));
    assert!(c.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn every_console_failure_step_preserves_its_code_and_authenticated_ids() {
    for (step, machine, image, expected) in [
        (DeployStep::Request, None, None, Step::Request),
        (DeployStep::Order, Some("123"), None, Step::Order),
        (DeployStep::Upload, Some("123"), None, Step::Upload),
        (DeployStep::Upload, Some("123"), Some("455"), Step::Upload),
        (DeployStep::Start, Some("123"), Some("455"), Step::Start),
    ] {
        let m = module(state(vec![Attempt::Fail(step, machine, image)]));
        let c = Chain::new(vec![order(1)]);
        step_once(&m, &c).await;
        let decoded = c.decoded();
        assert!(
            matches!(&decoded[0].body,AnswerBody::Failure{code,step,machine_id,image_id} if code=="provider_error"&&*step==expected&&machine_id==machine.unwrap_or("")&&image_id==image.unwrap_or(""))
        );
    }
}
async fn step_once(module: &Deployment, chain: &Chain) {
    step(module, chain).await;
}

#[tokio::test(start_paused = true)]
async fn unknown_provider_and_release_answer_request_without_console_mutation() {
    for unknown_provider in [true, false] {
        let s = state(vec![]);
        let m = module(s.clone());
        let mut unknown = order(1);
        if unknown_provider {
            unknown.provider = "missing".into();
        } else {
            unknown.release_id = [0x89; 32];
        }
        let c = Chain::new(vec![unknown]);
        step(&m, &c).await;
        assert!(s.lock().unwrap().plans.is_empty());
        assert!(
            matches!(&c.decoded()[0].body,AnswerBody::Failure{code,step:Step::Request,machine_id,image_id} if code=="not_found"&&machine_id.is_empty()&&image_id.is_empty())
        );
    }
}

#[tokio::test(start_paused = true)]
async fn mismatch_and_unconfirmed_mismatch_shutdown_never_reuse_the_machine() {
    for stop_fails in [false, true] {
        let s = state(vec![Attempt::Success, Attempt::SuccessOn("124")]);
        {
            let mut state = s.lock().unwrap();
            state.target_case = Some(ReportCase::OtherMeasurement);
            state.stop_fails = stop_fails;
        }
        let m = module(s.clone());
        let c = Chain::new(vec![order(1)]);
        step(&m, &c).await;
        let decoded = c.decoded();
        assert!(
            matches!(&decoded[0].body,AnswerBody::Failure{code,step,machine_id,image_id} if code==(if stop_fails{"provider_error"}else{"measurement_mismatch"})&&*step==(if stop_fails{Step::Stop}else{Step::Certify})&&machine_id=="123"&&image_id=="456")
        );
        assert!(
            !s.lock()
                .unwrap()
                .calls
                .iter()
                .any(|s| s.starts_with("delete-")),
            "shutdown itself must not delete"
        );
        c.acknowledge();
        s.lock().unwrap().target_case = None;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        let state = s.lock().unwrap();
        assert_eq!(state.plans.len(), 2);
        assert_eq!(state.plans[1], json!({"name":"packaged-default"}));
        assert_eq!(state.plans[0], state.plans[1]);
        assert!(!state.calls.contains(&"reuse:123".into()));
        let stopped = state.calls.iter().position(|s| s == "stop:123").unwrap();
        let deleted = state
            .calls
            .iter()
            .position(|s| s == "delete-machine:123")
            .unwrap();
        let image_deleted = state
            .calls
            .iter()
            .position(|s| s == "delete-image:456")
            .unwrap();
        let second = state.calls.iter().rposition(|s| s == "deploy").unwrap();
        assert!(stopped < deleted && deleted < second && image_deleted < second);
        drop(state);
        assert!(
            matches!(&c.decoded()[1].body, AnswerBody::Success { machine_id, .. } if machine_id == "124")
        );
    }
}

/// `wrong` machines on a Milan host, which the packaged Turin policy does not
/// admit, then machines on the packaged Turin host.
fn wrong_host_module(s: &Arc<Mutex<State>>, wrong: usize) -> Arc<Deployment> {
    let turin = Fixture::new(Product::Turin, Host::Packaged);
    let mut hosts = vec![(Fixture::new(Product::Milan, Host::NewChip), Fault::None); wrong];
    hosts.push((turin, Fault::None));
    s.lock().unwrap().target_hosts = hosts;
    let release = Sha256::digest(IMAGE).into();
    module_with(
        s.clone(),
        turin.policy(release),
        turin.collateral(),
        HOST_NOW,
    )
}

fn position(state: &State, call: &str) -> usize {
    state.calls.iter().position(|c| c == call).unwrap()
}

/// Proposed T §22.2 wrong host: within one attempt the module stops a machine on
/// a host the policy does not admit, deletes it and its image at once and
/// orders a new machine; the seller gets no answer for it.
#[tokio::test(start_paused = true)]
async fn a_wrong_host_machine_is_replaced_within_the_attempt() {
    let wrong = crate::orders::WRONG_HOST_LIMIT as usize - 1;
    let s = state(vec![
        Attempt::SuccessOn("123"),
        Attempt::SuccessOn("124"),
        Attempt::SuccessOn("125"),
    ]);
    let m = wrong_host_module(&s, wrong);
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 1);
    assert!(
        matches!(&decoded[0].body, AnswerBody::Success { machine_id, .. } if machine_id == "125"),
        "{:?}",
        decoded[0].body
    );
    assert!(decoded[0].delete_failures.is_empty());
    let state = s.lock().unwrap();
    assert_eq!(state.plans, vec![json!({"name":"packaged-default"}); 3]);
    for machine in ["123", "124"] {
        let stop = position(&state, &format!("stop:{machine}"));
        let deleted = position(&state, &format!("delete-machine:{machine}"));
        assert!(stop < deleted, "{machine} is stopped before its deletion");
    }
    assert!(position(&state, "delete-image:456") < position(&state, "delete-machine:124"));
    assert!(!state.calls.contains(&"stop:125".into()));
    assert!(!state.calls.iter().any(|call| call.starts_with("reuse:")));
}

/// Proposed T §22.2 wrong host: a failed shutdown ends the attempt at `stop`
/// as after a mismatch, and no further machine is ordered.
#[tokio::test(start_paused = true)]
async fn a_failed_wrong_host_shutdown_ends_the_attempt_at_stop() {
    let s = state(vec![Attempt::SuccessOn("123")]);
    let m = wrong_host_module(&s, 1);
    s.lock().unwrap().stop_fails = true;
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    let decoded = c.decoded();
    assert!(
        matches!(&decoded[0].body,AnswerBody::Failure{code,step,machine_id,image_id} if code=="provider_error"&&*step==Step::Stop&&machine_id=="123"&&image_id=="456"),
        "{:?}",
        decoded[0].body
    );
    let state = s.lock().unwrap();
    assert_eq!(state.plans.len(), 1);
    assert!(!state.calls.iter().any(|call| call.starts_with("delete-")));
}

/// Proposed T §22.2 wrong host and M §6 `WRONG_HOST_LIMIT`: after that many
/// wrong-host machines the attempt fails as any machine that cannot be brought
/// up, `policy_rejected` at `certify` with the last machine, and the order stays
/// open. Each machine was stopped and deleted; failed deletions are listed in the
/// answer, and the next attempt never reuses such a machine and orders anew.
#[tokio::test(start_paused = true)]
async fn the_wrong_host_limit_fails_the_attempt_and_the_next_attempt_orders_anew() {
    let limit = crate::orders::WRONG_HOST_LIMIT as usize;
    for fail_deletes in [false, true] {
        let s = state(vec![
            Attempt::SuccessOn("123"),
            Attempt::SuccessOn("124"),
            Attempt::SuccessOn("125"),
            Attempt::SuccessOn("126"),
        ]);
        let m = wrong_host_module(&s, limit);
        s.lock().unwrap().fail_deletes = fail_deletes;
        let c = Chain::new(vec![order(1)]);
        step(&m, &c).await;
        let decoded = c.decoded();
        assert_eq!(decoded.len(), 1);
        assert!(
            matches!(&decoded[0].body,AnswerBody::Failure{code,step,machine_id,image_id} if code=="policy_rejected"&&*step==Step::Certify&&machine_id=="125"&&image_id=="456"),
            "{:?}",
            decoded[0].body
        );
        let failures: Vec<_> = decoded[0]
            .delete_failures
            .iter()
            .map(|entry| (entry.resource, entry.resource_id.as_str()))
            .collect();
        let expected = if fail_deletes {
            vec![
                (Resource::Machine, "123"),
                (Resource::Image, "456"),
                (Resource::Machine, "124"),
                (Resource::Machine, "125"),
            ]
        } else {
            vec![]
        };
        assert_eq!(failures, expected);
        {
            let state = s.lock().unwrap();
            assert_eq!(state.plans.len(), limit);
            for machine in ["123", "124", "125"] {
                assert!(
                    position(&state, &format!("stop:{machine}"))
                        < position(&state, &format!("delete-machine:{machine}"))
                );
            }
            // Deletions keep failing: the labelled machines remain, and none is reused.
        }
        c.acknowledge();
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        let state = s.lock().unwrap();
        assert!(
            !state.calls.iter().any(|call| call.starts_with("reuse:")),
            "{:?}",
            state.calls
        );
        assert_eq!(state.plans.len(), limit + 1);
        assert_eq!(state.plans[limit], json!({"name":"packaged-default"}));
        drop(state);
        assert!(
            matches!(&c.decoded()[1].body, AnswerBody::Success { machine_id, .. } if machine_id == "126")
        );
    }
}

/// Proposed T §22.6 Restart: a machine that an earlier answer lists in its
/// deletion failures is a deletion debt after a restart, also when a later answer
/// names another machine: here wrong-host machine 123 was replaced by 124, whose
/// certification failed.
#[tokio::test(start_paused = true)]
async fn a_restart_after_a_failed_replacement_never_takes_the_replaced_machine() {
    let s = state(vec![
        Attempt::SuccessOn("123"),
        Attempt::SuccessOn("124"),
        Attempt::SuccessOn("125"),
    ]);
    let m = wrong_host_module(&s, 1);
    let turin = Fixture::new(Product::Turin, Host::Packaged);
    {
        let mut state = s.lock().unwrap();
        state.target_hosts = vec![
            (Fixture::new(Product::Milan, Host::NewChip), Fault::None),
            (turin, Fault::WrongNonce),
            (turin, Fault::None),
        ];
        state.fail_deletes = true;
    }
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    assert!(
        matches!(&c.decoded()[0].body, AnswerBody::Failure { code, step: Step::Certify, machine_id, .. } if code == "provider_error" && machine_id == "124")
    );
    c.acknowledge();
    drop(m);
    let before = s.lock().unwrap().calls.len();
    let restarted = wrong_host_module(&s, 1);
    s.lock().unwrap().target_hosts = vec![(turin, Fault::None)];
    step(&restarted, &c).await;
    assert!(
        matches!(&c.decoded()[1].body, AnswerBody::Failure { code, step: Step::Request, machine_id, image_id } if code == "restarted" && machine_id.is_empty() && image_id.is_empty()),
        "{:?}",
        c.decoded()[1].body
    );
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&restarted, &c).await;
    let state = s.lock().unwrap();
    assert!(
        !state.calls.contains(&"reuse:123".into()),
        "{:?}",
        state.calls
    );
    let deploy = state
        .calls
        .iter()
        .rposition(|call| call == "deploy")
        .unwrap();
    assert!(state.calls[before..deploy].contains(&"delete-machine:123".into()));
}

/// Proposed T §22.6 Restart: the rule holds for every restart, so a second
/// restart after `policy_rejected` still takes no replaced machine.
#[tokio::test(start_paused = true)]
async fn a_second_restart_after_policy_rejected_never_takes_a_replaced_machine() {
    let limit = crate::orders::WRONG_HOST_LIMIT as usize;
    let s = state(vec![
        Attempt::SuccessOn("123"),
        Attempt::SuccessOn("124"),
        Attempt::SuccessOn("125"),
        Attempt::SuccessOn("126"),
    ]);
    let m = wrong_host_module(&s, limit);
    s.lock().unwrap().fail_deletes = true;
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    c.acknowledge();
    drop(m);
    for restart in 1..=2 {
        let restarted = wrong_host_module(&s, limit);
        step(&restarted, &c).await;
        assert!(
            matches!(&c.decoded()[restart].body, AnswerBody::Failure { code, step: Step::Request, machine_id, image_id } if code == "restarted" && machine_id.is_empty() && image_id.is_empty()),
            "restart {restart}: {:?}",
            c.decoded()[restart].body
        );
        c.acknowledge();
    }
}

/// Proposed T §22.6 Restart: the replaced wrong-host machines whose deletion
/// failed are named only in the answer's `delete_failures`; a restart must
/// neither take them for an interrupted attempt nor reuse one of them.
#[tokio::test(start_paused = true)]
async fn a_restart_never_takes_wrong_host_machines_due_for_deletion_for_an_interrupted_attempt() {
    let limit = crate::orders::WRONG_HOST_LIMIT as usize;
    let s = state(vec![
        Attempt::SuccessOn("123"),
        Attempt::SuccessOn("124"),
        Attempt::SuccessOn("125"),
        Attempt::SuccessOn("126"),
    ]);
    let m = wrong_host_module(&s, limit);
    s.lock().unwrap().fail_deletes = true;
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    assert!(
        matches!(&c.decoded()[0].body, AnswerBody::Failure { code, machine_id, .. } if code == "policy_rejected" && machine_id == "125")
    );
    c.acknowledge();
    drop(m);
    let before = s.lock().unwrap().calls.len();
    let restarted = wrong_host_module(&s, limit);
    step(&restarted, &c).await;
    assert!(
        matches!(&c.decoded()[1].body, AnswerBody::Failure { code, step: Step::Request, machine_id, image_id } if code == "restarted" && machine_id.is_empty() && image_id.is_empty()),
        "{:?}",
        c.decoded()[1].body
    );
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&restarted, &c).await;
    let state = s.lock().unwrap();
    assert!(
        !state.calls.iter().any(|call| call.starts_with("reuse:")),
        "{:?}",
        state.calls
    );
    assert_eq!(state.plans.len(), limit + 1);
    assert_eq!(state.plans[limit], json!({"name":"packaged-default"}));
    // They are deletion debts, retried before the next attempt orders.
    let deploy = state
        .calls
        .iter()
        .rposition(|call| call == "deploy")
        .unwrap();
    for machine in ["123", "124"] {
        assert!(state.calls[before..deploy].contains(&format!("delete-machine:{machine}")));
    }
    drop(state);
    assert!(
        matches!(&c.decoded()[2].body, AnswerBody::Success { machine_id, .. } if machine_id == "126")
    );
}

#[tokio::test(start_paused = true)]
async fn deletion_failures_continue_after_success_without_another_answer_or_delivered_resource_deletion(
) {
    let s = state(vec![
        Attempt::Fail(DeployStep::Start, Some("123"), Some("455")),
        Attempt::Success,
    ]);
    s.lock().unwrap().fail_deletes = true;
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 2);
    assert!(matches!(decoded[1].body, AnswerBody::Success { .. }));
    assert_eq!(
        decoded[1].delete_failures,
        vec![DeleteFailure {
            resource: Resource::Image,
            resource_id: "455".into()
        }]
    );
    c.acknowledge();
    let before = s
        .lock()
        .unwrap()
        .calls
        .iter()
        .filter(|s| *s == "delete-image:455")
        .count();
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    step(&m, &c).await;
    assert_eq!(
        s.lock()
            .unwrap()
            .calls
            .iter()
            .filter(|s| *s == "delete-image:455")
            .count(),
        before
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    step(&m, &c).await;
    assert_eq!(
        s.lock()
            .unwrap()
            .calls
            .iter()
            .filter(|s| *s == "delete-image:455")
            .count(),
        before + 1
    );
    s.lock().unwrap().fail_deletes = false;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let after = s.lock().unwrap().calls.len();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert!(!s.lock().unwrap().calls[after..]
        .iter()
        .any(|s| s.starts_with("delete-")));
    assert_eq!(c.sent.lock().unwrap().len(), 2);
    assert!(!s
        .lock()
        .unwrap()
        .calls
        .iter()
        .any(|s| s == "delete-machine:123" || s == "delete-image:456"));
}

#[tokio::test(start_paused = true)]
async fn restart_does_not_answer_an_attempt_whose_resource_ids_are_already_in_a_result() {
    let first_state = state(vec![Attempt::Fail(
        DeployStep::Start,
        Some("123"),
        Some("455"),
    )]);
    let first = module(first_state);
    let c = Chain::new(vec![order(1)]);
    step(&first, &c).await;
    c.acknowledge();
    c.sent.lock().unwrap().clear();
    let s = state(vec![Attempt::Success]);
    {
        let mut state = s.lock().unwrap();
        state.machines = vec!["123".into()];
        state.images = vec!["455".into()];
    }
    let restarted = module(s.clone());
    step(&restarted, &c).await;
    let startup = c.decoded();
    assert_eq!(startup.len(), 1);
    assert_eq!(
        startup[0].attempt, 2,
        "the answered attempt is never answered again"
    );
    assert!(
        matches!(&startup[0].body, AnswerBody::Failure { code, step: Step::Request, machine_id, image_id }
        if code == "restarted" && machine_id.is_empty() && image_id.is_empty())
    );
    assert!(s.lock().unwrap().plans.is_empty());
    let answered = c.snapshot.lock().unwrap().results.clone();
    c.acknowledge();
    c.snapshot.lock().unwrap().results.splice(0..0, answered);
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    step(&restarted, &c).await;
    assert!(s.lock().unwrap().plans.is_empty());
    tokio::time::advance(Duration::from_secs(1)).await;
    step(&restarted, &c).await;
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[1].attempt, 3);
    assert!(matches!(decoded[1].body, AnswerBody::Success { .. }));
}

#[tokio::test(start_paused = true)]
async fn restart_with_new_labelled_resources_uses_highest_answered_attempt_plus_one() {
    let first = module(state(vec![Attempt::Fail(DeployStep::Request, None, None)]));
    let c = Chain::new(vec![order(1)]);
    step(&first, &c).await;
    c.acknowledge();
    c.sent.lock().unwrap().clear();
    let s = state(vec![]);
    {
        let mut state = s.lock().unwrap();
        state.machines = vec!["124".into()];
        state.images = vec!["457".into()];
    }
    let restarted = module(s);
    step(&restarted, &c).await;
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].attempt, 2);
    assert!(
        matches!(&decoded[0].body,AnswerBody::Failure{code,step:Step::Start,machine_id,image_id} if code=="restarted"&&machine_id=="124"&&image_id=="457")
    );
}

#[tokio::test(start_paused = true)]
async fn more_than_sixteen_failed_deletions_are_truncated_oldest_first_but_all_remain_due() {
    let s = state(vec![Attempt::Success]);
    {
        let mut state = s.lock().unwrap();
        state.machines = vec!["123".into()];
        state.images = (0..18).map(|i| format!("old-{i:02}")).collect();
        state.fail_deletes = true;
    }
    let m = module(s.clone());
    let c = Chain::recovery(vec![order(1)]);
    step(&m, &c).await;
    assert!(matches!(&c.decoded()[0].body,AnswerBody::Failure{code,..} if code=="restarted"));
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let decoded = c.decoded();
    let last = decoded.last().unwrap();
    assert!(matches!(last.body, AnswerBody::Success { .. }));
    assert_eq!(last.delete_failures.len(), 16);
    assert_eq!(
        last.delete_failures
            .iter()
            .map(|d| d.resource_id.clone())
            .collect::<Vec<_>>(),
        (0..16).map(|i| format!("old-{i:02}")).collect::<Vec<_>>()
    );
    assert_eq!(c.sent.lock().unwrap().last().unwrap().answer[144], 16);
    c.acknowledge();
    s.lock().unwrap().fail_deletes = false;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let calls = s.lock().unwrap().calls.clone();
    for i in 0..18 {
        assert_eq!(
            calls
                .iter()
                .filter(|s| *s == &format!("delete-image:old-{i:02}"))
                .count(),
            2
        );
    }
    assert!(!calls
        .iter()
        .any(|s| s == "delete-image:456" || s == "delete-machine:123"));
}

#[tokio::test(start_paused = true)]
async fn credential_replacement_does_not_redirect_cleanup_or_reused_machine_to_another_account() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Start, Some("123"), Some("455")),
        Attempt::Success,
    ]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    *m.providers["dummy"].session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(Zeroizing::new(SECOND_TOKEN.as_bytes().to_vec())),
    }));
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert!(s.lock().unwrap().calls.contains(&"delete-image:455".into()));
    assert_eq!(s.lock().unwrap().plans[1], json!({"server_id":123}));
}

/// A reused machine on a wrong host is stopped and deleted in the account that
/// owns it; its replacement is ordered with the current console credential.
#[tokio::test(start_paused = true)]
async fn a_wrong_host_replacement_after_a_credential_replacement_uses_the_current_credential() {
    let s = state(vec![
        Attempt::SuccessOn("123"),
        Attempt::SuccessOn("123"),
        Attempt::SuccessOn("124"),
    ]);
    let m = wrong_host_module(&s, 0);
    {
        let mut state = s.lock().unwrap();
        let turin = Fixture::new(Product::Turin, Host::Packaged);
        state.target_hosts = vec![
            (turin, Fault::WrongNonce),
            (Fixture::new(Product::Milan, Host::NewChip), Fault::None),
            (turin, Fault::None),
        ];
        state.deploy_tokens = Some(vec![]);
    }
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    assert!(
        matches!(&c.decoded()[0].body, AnswerBody::Failure { code, machine_id, .. } if code == "provider_error" && machine_id == "123")
    );
    *m.providers["dummy"].session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(Zeroizing::new(SECOND_TOKEN.as_bytes().to_vec())),
    }));
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let state = s.lock().unwrap();
    assert_eq!(state.plans[1], json!({"server_id":123}));
    assert!(state.calls.contains(&"stop:123".into()));
    assert!(state.calls.contains(&"delete-machine:123".into()));
    assert_eq!(
        state.deploy_tokens,
        Some(vec![
            TOKEN.as_bytes().to_vec(),
            TOKEN.as_bytes().to_vec(),
            SECOND_TOKEN.as_bytes().to_vec(),
        ])
    );
    drop(state);
    assert!(
        matches!(&c.decoded()[1].body, AnswerBody::Success { machine_id, .. } if machine_id == "124")
    );
}

#[tokio::test(start_paused = true)]
async fn panics_after_the_machine_receipt_preserve_known_certify_and_stop_progress() {
    for at_stop in [false, true] {
        let s = state(vec![Attempt::Success]);
        {
            let mut state = s.lock().unwrap();
            state.target_panics = !at_stop;
            state.stop_panics = at_stop;
            if at_stop {
                state.target_case = Some(ReportCase::OtherMeasurement);
            }
        }
        let m = module(s);
        let c = Chain::new(vec![order(1)]);
        step(&m, &c).await;
        let decoded = c.decoded();
        assert_eq!(decoded.len(), 1);
        assert!(
            matches!(&decoded[0].body,AnswerBody::Failure{code,step,machine_id,image_id} if code=="internal"&&*step==(if at_stop{Step::Stop}else{Step::Certify})&&machine_id=="123"&&image_id=="456")
        );
    }
}

#[tokio::test(start_paused = true)]
async fn unavailable_discovery_cannot_authorize_a_duplicate_deployment_and_recovery_remains_retryable(
) {
    let s = state(vec![Attempt::Success]);
    s.lock().unwrap().fail_find = true;
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    prime_live(&m, &c).await;
    for _ in 0..2 {
        assert!(m.process_chain(&c, &chain_inputs()).await.is_ok());
        assert!(s.lock().unwrap().plans.is_empty());
        assert!(c.sent.lock().unwrap().is_empty());
    }
    s.lock().unwrap().fail_find = false;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn pending_success_answer_does_not_suspend_outstanding_deletion_retries() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Start, Some("123"), Some("455")),
        Attempt::Success,
    ]);
    s.lock().unwrap().fail_deletes = true;
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    // D3: the success answer, the second send, is refused (G11), so it is sent again.
    c.snapshot.lock().unwrap().answer_refusals = vec![(2, NOT_ACTIVE)];
    step(&m, &c).await;
    let before = s
        .lock()
        .unwrap()
        .calls
        .iter()
        .filter(|s| *s == "delete-image:455")
        .count();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(
        s.lock()
            .unwrap()
            .calls
            .iter()
            .filter(|s| *s == "delete-image:455")
            .count(),
        before + 1
    );
    assert_eq!(s.lock().unwrap().plans.len(), 2);
    assert_eq!(c.sent.lock().unwrap().len(), 3);
    let sent = c.sent.lock().unwrap();
    assert_eq!(sent[1].answer, sent[2].answer);
    assert_eq!(sent[1].answer_sig, sent[2].answer_sig);
}

#[tokio::test(start_paused = true)]
async fn concurrent_chain_iterations_serialize_attempts_across_distinct_orders() {
    let s = state(vec![Attempt::Success, Attempt::Success]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1), order(2)]);
    prime_live(&m, &c).await;
    let inputs = chain_inputs();
    let (a, b) = tokio::join!(m.process_chain(&c, &inputs), m.process_chain(&c, &inputs));
    a.unwrap();
    b.unwrap();
    let state = s.lock().unwrap();
    assert_eq!(state.plans.len(), 2);
    assert_eq!(state.max_active, 1);
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].attempt, 1);
    assert_eq!(decoded[1].attempt, 1);
}

#[tokio::test(start_paused = true)]
async fn restart_does_not_delete_an_unlabelled_resource_based_only_on_a_previous_failure_id() {
    let first = module(state(vec![Attempt::Fail(
        DeployStep::Start,
        Some("123"),
        Some("455"),
    )]));
    let c = Chain::new(vec![order(1)]);
    step(&first, &c).await;
    c.acknowledge();
    c.sent.lock().unwrap().clear();
    let s = state(vec![Attempt::Success]);
    let restarted = module(s.clone());
    step(&restarted, &c).await;
    let startup = c.decoded();
    assert_eq!(startup.len(), 1);
    assert_eq!(
        startup[0].attempt, 2,
        "the answered attempt is never answered again"
    );
    assert!(
        matches!(&startup[0].body, AnswerBody::Failure { code, step: Step::Request, machine_id, image_id }
        if code == "restarted" && machine_id.is_empty() && image_id.is_empty())
    );
    assert!(s.lock().unwrap().plans.is_empty());
    let answered = c.snapshot.lock().unwrap().results.clone();
    c.acknowledge();
    c.snapshot.lock().unwrap().results.splice(0..0, answered);
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    step(&restarted, &c).await;
    assert!(s.lock().unwrap().plans.is_empty());
    tokio::time::advance(Duration::from_secs(1)).await;
    step(&restarted, &c).await;
    let calls = s.lock().unwrap().calls.clone();
    assert!(!calls
        .iter()
        .any(|s| s == "delete-machine:123" || s == "delete-image:455"));
    assert!(
        !calls.contains(&"reuse:123".into()),
        "a bare answer ID cannot authorize reuse without the order label"
    );
    assert_eq!(
        s.lock().unwrap().plans,
        vec![json!({"name":"packaged-default"})]
    );
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[1].attempt, 3);
    assert!(matches!(decoded[1].body, AnswerBody::Success { .. }));
}

#[tokio::test(start_paused = true)]
async fn plugin_panics_after_authenticated_receipts_preserve_order_upload_and_start_progress() {
    for (reported, machine, image, expected) in [
        (DeployStep::Order, Some("123"), None, Step::Order),
        (DeployStep::Upload, Some("123"), None, Step::Upload),
        (DeployStep::Upload, Some("123"), Some("455"), Step::Upload),
        (DeployStep::Start, Some("123"), Some("455"), Step::Start),
    ] {
        let m = module(state(vec![Attempt::PanicAt(reported, machine, image)]));
        let c = Chain::new(vec![order(1)]);
        step(&m, &c).await;
        let decoded = c.decoded();
        assert_eq!(decoded.len(), 1);
        assert!(
            matches!(&decoded[0].body,AnswerBody::Failure{code,step,machine_id,image_id} if code=="internal"&&*step==expected&&machine_id==machine.unwrap_or("")&&image_id==image.unwrap_or(""))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_success_event_from_another_verifier_or_operator_cannot_close_the_paid_order() {
    for another_operator in [false, true] {
        let first = module(state(vec![Attempt::Success]));
        let c = Chain::new(vec![order(1)]);
        step(&first, &c).await;
        let sent = c.sent.lock().unwrap()[0].clone();
        let mut foreign = DeployResult::from_answer(&sent, OPERATOR).unwrap();
        if another_operator {
            foreign.operator = [0x34; 32];
        } else {
            foreign.nitro_verifier = [0x99; 64];
        }
        c.snapshot.lock().unwrap().results = vec![foreign];
        c.sent.lock().unwrap().clear();
        let s = state(vec![Attempt::Success]);
        let restarted = module(s.clone());
        step(&restarted, &c).await;
        assert!(s.lock().unwrap().plans.is_empty());
        assert!(
            matches!(&c.decoded()[0].body, AnswerBody::Failure {code, step:Step::Request,..} if code == "restarted")
        );
        assert_eq!(c.sent.lock().unwrap().len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn an_ambiguous_uploads_labelled_image_is_deleted_before_the_next_attempt() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Upload, Some("123"), None),
        Attempt::Success,
    ]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    {
        let mut resources = s.lock().unwrap();
        resources.machines = vec!["123".into()];
        resources.images = vec!["orphan-455".into()];
    }
    c.acknowledge();
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    let resources = s.lock().unwrap();
    let cleanup = resources
        .calls
        .iter()
        .position(|s| s == "delete-image:orphan-455")
        .expect("labelled orphan image must be deleted");
    let deploy = resources.calls.iter().rposition(|s| s == "deploy").unwrap();
    assert!(cleanup < deploy);
    assert!(!resources.calls.contains(&"delete-machine:123".into()));
    assert_eq!(resources.plans[1], json!({"server_id":123}));
}

#[tokio::test(start_paused = true)]
async fn unavailable_cleanup_discovery_blocks_the_next_upload_until_ownership_is_known() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Upload, Some("123"), None),
        Attempt::Success,
    ]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    c.acknowledge();
    s.lock().unwrap().fail_find = true;
    tokio::time::advance(RETRY).await;
    assert!(m.process_chain(&c, &chain_inputs()).await.is_ok());
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    s.lock().unwrap().fail_find = false;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn independent_panic_resource_cleanup_retains_the_attempts_selected_session() {
    for rotated in [false, true] {
        let mut attempts = vec![];
        if rotated {
            attempts.push(Attempt::Fail(DeployStep::Request, None, None));
        }
        attempts.extend([
            Attempt::PanicAt(DeployStep::Start, Some("124"), Some("457")),
            Attempt::Success,
        ]);
        let s = state(attempts);
        s.lock().unwrap().refuse_reuse = true;
        let m = module(s.clone());
        let c = Chain::new(vec![order(1)]);
        if rotated {
            step(&m, &c).await;
            c.acknowledge();
            *m.providers["dummy"].session.write().unwrap() = Some(Arc::new(Session {
                key_origin: KeyOrigin::Operator,
                key_id: None,
                state: Box::new(Zeroizing::new(SECOND_TOKEN.as_bytes().to_vec())),
            }));
            s.lock().unwrap().expected_token = Some(SECOND_TOKEN.as_bytes().to_vec());
            s.lock().unwrap().expected_find_token = Some(TOKEN.as_bytes().to_vec());
            tokio::time::advance(RETRY).await;
        }
        step(&m, &c).await;
        let decoded = c.decoded();
        assert!(
            matches!(&decoded.last().unwrap().body,AnswerBody::Failure{code,step:Step::Start,machine_id,image_id} if code=="internal"&&machine_id=="124"&&image_id=="457")
        );
        c.acknowledge();
        s.lock().unwrap().expected_find_token = None;
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        let calls = s.lock().unwrap().calls.clone();
        assert!(calls.contains(&"delete-machine:124".into()));
        assert!(calls.contains(&"delete-image:457".into()));
    }
}

#[tokio::test(start_paused = true)]
async fn independent_restart_recovery_waits_for_console_credentials_before_answering() {
    let s = state(vec![]);
    {
        let mut resources = s.lock().unwrap();
        resources.machines = vec!["124".into()];
        resources.images = vec!["457".into()];
    }
    let m = module(s.clone());
    let c = Chain::recovery(vec![order(1)]);
    let session = m.providers["dummy"].session.write().unwrap().take();
    step(&m, &c).await;
    assert!(
        c.sent.lock().unwrap().is_empty(),
        "missing credentials do not prove that the order was queued"
    );
    assert!(s.lock().unwrap().plans.is_empty());
    *m.providers["dummy"].session.write().unwrap() = session;
    step(&m, &c).await;
    let decoded = c.decoded();
    assert_eq!(decoded.len(), 1);
    assert!(
        matches!(&decoded[0].body,AnswerBody::Failure{code,step:Step::Start,machine_id,image_id} if code=="restarted"&&machine_id=="124"&&image_id=="457")
    );
}

#[tokio::test(start_paused = true)]
async fn run_orders_recovers_when_the_secret_api_activates_credentials_without_a_chain_event() {
    for fail_wait in [false, true] {
        let s = state(vec![]);
        {
            let mut resources = s.lock().unwrap();
            resources.machines = vec!["124".into()];
            resources.images = vec!["457".into()];
        }
        let m = module(s);
        *m.providers["dummy"].session.write().unwrap() = None;
        let c = Arc::new(Chain::recovery(vec![order(1)]));
        c.fail_wait.store(fail_wait, Ordering::Relaxed);
        let task = tokio::spawn(m.clone().run_orders(c.clone(), chain_inputs()));
        c.snapshot_seen.notified().await;
        if fail_wait {
            c.wait_seen.notified().await;
        }
        tokio::task::yield_now().await;
        assert!(c.sent.lock().unwrap().is_empty());
        let sealed = secret_request(
            &owner(),
            &m.status(),
            "provider_credential",
            "dummy",
            1,
            TOKEN.as_bytes(),
        );
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/secrets")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&sealed).unwrap()))
            .unwrap();
        assert!(crate::secret(axum::extract::State(m), request)
            .await
            .is_ok());
        let answered = tokio::time::timeout(Duration::from_secs(1), c.answer_sent.notified()).await;
        task.abort();
        assert!(
            answered.is_ok(),
            "accepted credentials must wake the event-driven order worker"
        );
        let decoded = c.decoded();
        assert_eq!(decoded.len(), 1);
        assert!(
            matches!(&decoded[0].body,AnswerBody::Failure{code,step:Step::Start,machine_id,image_id} if code=="restarted"&&machine_id=="124"&&image_id=="457")
        );
    }
}

/// M D3/D4 (revised): a proved `not_active` refusal is a native result; the read that shows it
/// resends at once, and neither a timer nor the event wait's backoff delays it.
#[tokio::test(start_paused = true)]
async fn round6j_a_proved_refusal_is_resent_on_its_read_despite_wait_failure() {
    let deployment = module(state(vec![Attempt::Success]));
    let chain = Arc::new(Chain::new(vec![order(1)]));
    prime_live(&deployment, &chain).await;
    step(&deployment, &chain).await;
    chain.answer_sent.notified().await;
    chain.snapshot.lock().unwrap().answer_refusals = vec![(1, NOT_ACTIVE)];
    chain.fail_wait.store(true, Ordering::Relaxed);
    let task = tokio::spawn(deployment.run_orders(chain.clone(), chain_inputs()));
    let retried = tokio::time::timeout(Duration::from_secs(1), chain.answer_sent.notified()).await;
    task.abort();
    assert!(
        retried.is_ok(),
        "the refused answer goes on the read of its refusal"
    );
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
}

/// M D3 (revised): a send whose transport fails gives no native result, so the answer is
/// never resent by time, however long; it stays pending for its native outcome.
#[tokio::test(start_paused = true)]
async fn an_unknown_send_outcome_is_never_resent_by_time() {
    let deployment = module(state(vec![Attempt::Success]));
    let chain = Chain::new(vec![order(1)]);
    let nonce = 7;
    *chain.send_failure.lock().unwrap() = Some(crate::orders::SendFailure::Unknown(
        "cannot reach parent stand".into(),
        Some(nonce),
    ));
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    for _ in 0..3 {
        tokio::time::advance(RETRY + Duration::from_secs(1)).await;
        step(&deployment, &chain).await;
    }
    assert_eq!(
        chain.sent.lock().unwrap().len(),
        1,
        "no resend without a native result"
    );
    chain.snapshot.lock().unwrap().answer_refusals = vec![(nonce + 1, NOT_ACTIVE)];
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    chain.snapshot.lock().unwrap().answer_refusals = vec![(nonce, NOT_ACTIVE)];
    step(&deployment, &chain).await;
    let sent = chain.sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
}

/// M D3/D4 (revised): a send that the native path proves not executed goes again on the next
/// read with current registration, without waiting for a timer.
#[tokio::test(start_paused = true)]
async fn a_send_proved_not_executed_goes_again_on_the_next_read() {
    let deployment = module(state(vec![Attempt::Success]));
    let chain = Chain::new(vec![order(1)]);
    *chain.send_failure.lock().unwrap() = Some(crate::orders::SendFailure::NotExecuted(
        "local stand command failed: rejected".into(),
    ));
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    step(&deployment, &chain).await;
    let sent = chain.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the same signed answer");
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn round6j_worker_status_sanitizes_errors_and_clears_snapshot_error_on_recovery() {
    let deployment = module(state(vec![]));
    let chain = Arc::new(Chain::new(vec![]));
    chain.fail_snapshot.store(true, Ordering::Relaxed);
    chain.fail_wait.store(true, Ordering::Relaxed);
    let task = tokio::spawn(deployment.clone().run_orders(chain.clone(), chain_inputs()));
    chain.wait_seen.notified().await;
    chain.snapshot_seen.notified().await;
    let status = deployment.status();
    assert_eq!(
        status["order_worker"]["snapshot_error"],
        "chain_snapshot_failed"
    );
    assert_eq!(status["order_worker"]["wait_error"], "chain_wait_failed");
    assert!(!status.to_string().contains("sentinel-secret"));
    chain.fail_snapshot.store(false, Ordering::Relaxed);
    chain.fail_wait.store(false, Ordering::Relaxed);
    deployment.orders_changed.notify_one();
    chain.snapshot_seen.notified().await;
    tokio::task::yield_now().await;
    let status = deployment.status();
    assert!(status["order_worker"]["snapshot_error"].is_null());
    assert_eq!(status["order_worker"]["wait_error"], "chain_wait_failed");
    chain.event.notify_one();
    chain.snapshot_seen.notified().await;
    tokio::task::yield_now().await;
    let status = deployment.status();
    task.abort();
    assert!(status["order_worker"]["snapshot_error"].is_null());
    assert!(status["order_worker"]["wait_error"].is_null());
}

#[cfg(feature = "test-certificates")]
struct BlockedSnapshot(tokio::sync::Notify);

#[cfg(feature = "test-certificates")]
struct ParentErrors(&'static str, &'static str, tokio::sync::Notify);

#[cfg(feature = "test-certificates")]
#[async_trait]
impl DeploymentChain for ParentErrors {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        Err(self.0.into())
    }
    async fn next_event(&self) -> Result<(), String> {
        self.2.notify_one();
        Err(self.1.into())
    }
    async fn send(
        &self,
        _: [u8; 64],
        _: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        unreachable!("no orders are read")
    }
}

#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn round6j_status_preserves_only_exact_fixed_parent_errors() {
    for (snapshot, wait, expected_snapshot, expected_wait) in [
        (
            "cannot reach parent stand",
            "parent stand wait failed",
            "cannot reach parent stand",
            "parent stand wait failed",
        ),
        (
            "cannot reach parent stand: sentinel-secret",
            "parent stand wait failed: sentinel-secret",
            "chain_snapshot_failed",
            "chain_wait_failed",
        ),
    ] {
        let deployment = module(state(vec![]));
        let chain = Arc::new(ParentErrors(snapshot, wait, tokio::sync::Notify::new()));
        let task = tokio::spawn(deployment.clone().run_orders(chain.clone(), chain_inputs()));
        chain.2.notified().await;
        let status = deployment.status();
        task.abort();
        assert_eq!(status["order_worker"]["snapshot_error"], expected_snapshot);
        assert_eq!(status["order_worker"]["wait_error"], expected_wait);
        assert!(!status.to_string().contains("sentinel-secret"));
    }
}

#[cfg(feature = "test-certificates")]
#[async_trait]
impl DeploymentChain for BlockedSnapshot {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        self.0.notify_one();
        std::future::pending().await
    }
    async fn next_event(&self) -> Result<(), String> {
        std::future::pending().await
    }
    async fn send(
        &self,
        _: [u8; 64],
        _: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        unreachable!("no orders are read")
    }
}

#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn round6j_status_remains_available_while_a_snapshot_holds_the_orders_lock() {
    let deployment = module(state(vec![]));
    let chain = Arc::new(BlockedSnapshot(tokio::sync::Notify::new()));
    let task = tokio::spawn(deployment.clone().run_orders(chain.clone(), chain_inputs()));
    chain.0.notified().await;
    assert!(deployment.orders.try_lock().is_err());
    let request = axum::http::Request::builder()
        .uri("/v1/status")
        .body(axum::body::Body::empty())
        .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        crate::status(axum::extract::State(deployment), request),
    )
    .await;
    task.abort();
    let status = match result.expect("status must not wait for the order worker") {
        Ok(status) => status.0,
        Err(_) => panic!("the existing status endpoint must accept a query-free GET"),
    };
    assert_eq!(
        status["order_worker"],
        json!({"snapshot_error":null,"wait_error":null})
    );
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_answer_is_never_sent_again_on_silence() {
    let m = module(state(vec![Attempt::Success]));
    let c = Arc::new(Chain::new(vec![order(1)]));
    prime_live(&m, &c).await;
    *c.first_send_delay.lock().unwrap() = Some(RETRY + Duration::from_secs(1));
    let task = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
    c.answer_sent.notified().await;
    for _ in 0..3 {
        tokio::time::advance(RETRY + Duration::from_secs(1)).await;
        c.event.notify_one();
        settle().await;
    }
    task.abort();
    assert_eq!(
        c.sent.lock().unwrap().len(),
        1,
        "M D3: silence alone does not authorize resending"
    );
}

#[tokio::test(start_paused = true)]
async fn an_answer_is_sent_again_only_after_a_proved_refusal() {
    let deployment = module(state(vec![Attempt::Success]));
    let chain = Chain::new(vec![order(1)]);
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    tokio::time::advance(RETRY).await;
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1, "silence");
    // G11: the module wallet's `tee.call.failed` for `deploy_answer`.
    chain.snapshot.lock().unwrap().answer_refusals = vec![(1, NOT_ACTIVE)];
    step(&deployment, &chain).await;
    tokio::time::advance(RETRY).await;
    step(&deployment, &chain).await;
    let sent = chain.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2, "M D3: a proved refusal is retried");
    assert_eq!(sent[0], sent[1], "the same signed answer");
    drop(sent);
    // The same refusal explains only one send.
    tokio::time::advance(RETRY).await;
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn of_two_answers_in_flight_to_one_destination_only_the_refused_nonce_is_sent_again() {
    let deployment = module(state(vec![Attempt::Success, Attempt::Success]));
    let chain = Chain::new(vec![order(1), order(2)]);
    step(&deployment, &chain).await;
    let first = chain.sent.lock().unwrap().clone();
    assert_eq!(first.len(), 2, "two independent answers are in flight");
    // G11: the Nitro verifier refused the send with the original W1 nonce 2 only.
    chain.snapshot.lock().unwrap().answer_refusals = vec![(2, NOT_ACTIVE)];
    step(&deployment, &chain).await;
    tokio::time::advance(RETRY).await;
    step(&deployment, &chain).await;
    let sent = chain.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 3, "M D3: only the refused answer is sent again");
    assert_eq!(sent[2], first[1], "the same signed answer of nonce 2");
    // The refusal of nonce 2 proves nothing about nonce 1 or the new send (nonce 3).
    tokio::time::advance(RETRY).await;
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_refusal_with_another_nonce_resends_nothing() {
    let deployment = module(state(vec![Attempt::Success, Attempt::Success]));
    let chain = Chain::new(vec![order(1), order(2)]);
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
    // G11: a refusal is never matched by its count or method, only by the original nonce.
    chain.snapshot.lock().unwrap().answer_refusals = vec![(7, NOT_ACTIVE), (8, NOT_ACTIVE)];
    step(&deployment, &chain).await;
    tokio::time::advance(RETRY).await;
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn restart_of_a_reused_machine_ignores_discovery_order_and_preserves_previous_cleanup_debt() {
    for reverse in [false, true] {
        let previous = module(state(vec![]));
        let key = previous.core.signing_pubkey();
        let debt = vec![
            DeleteFailure {
                resource: Resource::Machine,
                resource_id: "123".into(),
            },
            DeleteFailure {
                resource: Resource::Image,
                resource_id: "455".into(),
            },
        ];
        let mut results = vec![];
        for (attempt, code, machine, image, deletions) in [
            (1, "measurement_mismatch", "123", "455", vec![]),
            (2, "provider_error", "124", "456", debt.clone()),
        ] {
            let answer = answer::Answer {
                module_pubkey: key,
                module_release_id: [0x71; 32],
                wallet: order(1).wallet,
                order: 1,
                attempt,
                delete_failures: deletions,
                body: AnswerBody::Failure {
                    code: code.into(),
                    step: if attempt == 1 {
                        Step::Certify
                    } else {
                        Step::Start
                    },
                    machine_id: machine.into(),
                    image_id: image.into(),
                },
            };
            let bytes = answer::encode(&answer).unwrap();
            let signature = hex::decode(previous.core.sign_digest(&Sha256::digest(&bytes).into()))
                .unwrap()
                .try_into()
                .unwrap();
            results.push(
                DeployResult::from_answer(
                    &DeployAnswer {
                        nitro_verifier: chain_inputs().nitro_verifier,
                        answer: bytes,
                        answer_sig: signature,
                        relay: None,
                    },
                    OPERATOR,
                )
                .unwrap(),
            );
        }
        let s = state(vec![Attempt::Success]);
        {
            let mut resources = s.lock().unwrap();
            resources.machines = if reverse {
                vec!["124".into(), "123".into()]
            } else {
                vec!["123".into(), "124".into()]
            };
            resources.images = vec!["455".into(), "456".into(), "457".into()];
        }
        let m = module(s.clone());
        let c = Chain::recovery(vec![order(1)]);
        c.snapshot.lock().unwrap().results = results;
        step(&m, &c).await;
        let decoded = c.decoded();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].attempt, 3);
        assert!(
            matches!(&decoded[0].body,AnswerBody::Failure{code,step:Step::Start,machine_id,image_id} if code=="restarted"&&machine_id=="124"&&image_id=="457")
        );
        assert_eq!(decoded[0].delete_failures, debt);
        c.acknowledge();
        tokio::time::advance(RETRY).await;
        step(&m, &c).await;
        let resources = s.lock().unwrap();
        assert_eq!(resources.plans[0], json!({"server_id":124}));
        assert!(!resources.calls.contains(&"reuse:123".into()));
    }
}

async fn successful_result() -> (Chain, Arc<Deployment>) {
    let first = module(state(vec![Attempt::Success]));
    let chain = Chain::new(vec![order(1)]);
    step(&first, &chain).await;
    chain.acknowledge();
    chain.sent.lock().unwrap().clear();
    (chain, first)
}

#[tokio::test(start_paused = true)]
async fn successful_restart_recovers_deletion_debt_omitted_beyond_sixteen_and_foreign_labels_survive(
) {
    let (c, _) = successful_result().await;
    let s = state(vec![]);
    let own_label = crate::orders::order_label(&order_contract(), 1);
    let foreign_label = crate::orders::order_label(&order_contract(), 2);
    {
        let mut resources = s.lock().unwrap();
        resources.labelled.insert(
            own_label.clone(),
            ConsoleResources {
                machine_ids: vec!["123".into(), "unused-machine".into()],
                image_ids: std::iter::once("456".into())
                    .chain((0..20).map(|i| format!("debt-{i}")))
                    .collect(),
            },
        );
        resources.labelled.insert(
            foreign_label.clone(),
            ConsoleResources {
                machine_ids: vec!["foreign-machine".into()],
                image_ids: vec!["foreign-image".into()],
            },
        );
        resources.fail_deletes = true;
    }
    let restarted = module(s.clone());
    step(&restarted, &c).await;
    s.lock().unwrap().fail_deletes = false;
    *restarted.providers["dummy"].session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(Zeroizing::new(SECOND_TOKEN.as_bytes().to_vec())),
    }));
    tokio::time::advance(RETRY).await;
    step(&restarted, &c).await;
    let resources = s.lock().unwrap();
    let own = &resources.labelled[&own_label];
    assert_eq!(own.machine_ids, vec!["123"]);
    assert_eq!(own.image_ids, vec!["456"]);
    assert_eq!(
        resources.labelled[&foreign_label].machine_ids,
        vec!["foreign-machine"]
    );
    assert_eq!(
        resources.labelled[&foreign_label].image_ids,
        vec!["foreign-image"]
    );
    for i in 0..20 {
        assert_eq!(
            resources
                .calls
                .iter()
                .filter(|call| *call == &format!("delete-image:debt-{i}"))
                .count(),
            2
        );
    }
    assert!(!resources.calls.iter().any(|call| call == "deploy"
        || call == "delete-machine:123"
        || call == "delete-image:456"));
    assert!(c.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn successful_restart_discovery_failure_remains_retryable_and_never_deletes_unlabelled_ids() {
    let (c, _) = successful_result().await;
    let s = state(vec![]);
    {
        let mut resources = s.lock().unwrap();
        resources.fail_find = true;
        resources.labelled.insert(
            crate::orders::order_label(&order_contract(), 1),
            ConsoleResources {
                machine_ids: vec!["123".into()],
                image_ids: vec!["456".into(), "debt".into()],
            },
        );
    }
    let restarted = module(s.clone());
    for _ in 0..2 {
        assert!(restarted.process_chain(&c, &chain_inputs()).await.is_ok());
        assert!(!s
            .lock()
            .unwrap()
            .calls
            .iter()
            .any(|call| call.starts_with("delete-") || call == "deploy"));
    }
    assert_eq!(
        s.lock()
            .unwrap()
            .calls
            .iter()
            .filter(|call| call.starts_with("find:"))
            .count(),
        1
    );
    s.lock().unwrap().fail_find = false;
    step(&restarted, &c).await;
    assert!(!s
        .lock()
        .unwrap()
        .calls
        .iter()
        .any(|call| call.starts_with("delete-")));
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    step(&restarted, &c).await;
    assert!(!s
        .lock()
        .unwrap()
        .calls
        .iter()
        .any(|call| call.starts_with("delete-")));
    tokio::time::advance(Duration::from_secs(1)).await;
    step(&restarted, &c).await;
    assert!(s
        .lock()
        .unwrap()
        .calls
        .contains(&"delete-image:debt".into()));
    assert!(c.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn successful_restart_never_deletes_delivered_pair_even_if_listed_as_deletion_debt() {
    let first = module(state(vec![Attempt::Success]));
    let c = Chain::new(vec![order(1)]);
    step(&first, &c).await;
    let mut result = c.sent.lock().unwrap()[0].clone();
    let mut decoded = answer::decode(&result.answer).unwrap();
    decoded.delete_failures = vec![
        DeleteFailure {
            resource: Resource::Machine,
            resource_id: "123".into(),
        },
        DeleteFailure {
            resource: Resource::Image,
            resource_id: "456".into(),
        },
        DeleteFailure {
            resource: Resource::Image,
            resource_id: "foreign-image".into(),
        },
    ];
    result.answer = answer::encode(&decoded).unwrap();
    result.answer_sig = crate::certificate::decode_hex(
        &first
            .core
            .sign_digest(&Sha256::digest(&result.answer).into()),
    )
    .unwrap();
    c.snapshot.lock().unwrap().results =
        vec![DeployResult::from_answer(&result, OPERATOR).unwrap()];
    c.sent.lock().unwrap().clear();
    let s = state(vec![]);
    s.lock().unwrap().labelled.insert(
        crate::orders::order_label(&order_contract(), 1),
        ConsoleResources {
            machine_ids: vec!["123".into()],
            image_ids: vec!["456".into(), "debt".into()],
        },
    );
    let restarted = module(s.clone());
    step(&restarted, &c).await;
    let calls = s.lock().unwrap().calls.clone();
    assert!(calls.contains(&"delete-image:debt".into()));
    assert!(!calls.iter().any(|call| call == "delete-machine:123"
        || call == "delete-image:456"
        || call == "delete-image:foreign-image"));
}

#[tokio::test(start_paused = true)]
async fn no_resource_startup_answers_restarted_request_then_waits_for_result_and_retry() {
    let s = state(vec![Attempt::Success]);
    let m = module(s.clone());
    let c = Chain::recovery(vec![order(1)]);
    step(&m, &c).await;
    assert!(s.lock().unwrap().plans.is_empty());
    assert!(
        matches!(&c.decoded()[0].body, AnswerBody::Failure {code,step:Step::Request,machine_id,image_id}
        if code == "restarted" && machine_id.is_empty() && image_id.is_empty())
    );
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert!(s.lock().unwrap().plans.is_empty());
    c.acknowledge();
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 1);
    assert_eq!(c.decoded().last().unwrap().attempt, 2);
}

#[tokio::test(start_paused = true)]
async fn a_plugin_success_without_a_delivered_image_cannot_produce_a_success_answer() {
    let s = state(vec![Attempt::Success]);
    s.lock().unwrap().omit_image = true;
    let m = module(s);
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    let answers = c.decoded();
    assert_eq!(answers.len(), 1);
    assert!(matches!(&answers[0].body, AnswerBody::Failure { code, .. }
        if code == "internal" || code == "provider_error"));
}

#[tokio::test(start_paused = true)]
async fn success_answer_contains_the_exact_delivered_image_from_the_console_receipt() {
    let first = module(state(vec![Attempt::Success]));
    let chain = Chain::new(vec![order(1)]);
    step(&first, &chain).await;
    let outgoing = chain.sent.lock().unwrap();
    assert!(
        outgoing[0].answer.ends_with(b"\x03456"),
        "the signed answer must carry the plugin's delivered image"
    );
}

#[tokio::test(start_paused = true)]
async fn run_orders_survives_transient_success_cleanup_discovery_and_retries_at_the_deadline() {
    let (chain, _) = successful_result().await;
    let chain = Arc::new(chain);
    let s = state(vec![]);
    let own_label = crate::orders::order_label(&order_contract(), 1);
    let foreign_label = crate::orders::order_label(&order_contract(), 2);
    {
        let mut resources = s.lock().unwrap();
        resources.fail_find = true;
        resources.labelled.insert(
            own_label.clone(),
            ConsoleResources {
                machine_ids: vec!["123".into(), "unused-machine".into()],
                image_ids: vec!["456".into(), "old-image".into()],
            },
        );
        resources.labelled.insert(
            foreign_label.clone(),
            ConsoleResources {
                machine_ids: vec!["foreign-machine".into()],
                image_ids: vec!["foreign-image".into()],
            },
        );
    }
    let restarted = module(s.clone());
    chain.snapshot_seen.notified().await;
    let task = tokio::spawn(restarted.clone().run_orders(chain.clone(), chain_inputs()));
    chain.snapshot_seen.notified().await;
    tokio::task::yield_now().await;
    let alive_after_failure = !task.is_finished();
    let initial_find_count = s
        .lock()
        .unwrap()
        .calls
        .iter()
        .filter(|call| call.starts_with("find:"))
        .count();
    s.lock().unwrap().fail_find = false;
    *restarted.providers["dummy"].session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(Zeroizing::new(SECOND_TOKEN.as_bytes().to_vec())),
    }));
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let early_calls = s.lock().unwrap().calls.clone();
    tokio::time::advance(Duration::from_secs(1)).await;
    let retried =
        tokio::time::timeout(Duration::from_secs(1), chain.snapshot_seen.notified()).await;
    tokio::task::yield_now().await;
    let alive_after_retry = !task.is_finished();
    let calls = s.lock().unwrap().calls.clone();
    let own = s.lock().unwrap().labelled[&own_label].clone();
    let foreign = s.lock().unwrap().labelled[&foreign_label].clone();
    task.abort();
    assert!(
        alive_after_failure,
        "transient cleanup discovery failure must not terminate the order worker"
    );
    assert_eq!(initial_find_count, 1);
    assert_eq!(
        early_calls
            .iter()
            .filter(|call| call.starts_with("find:"))
            .count(),
        1,
        "discovery retry waits for the full retry interval"
    );
    assert!(!early_calls
        .iter()
        .any(|call| call.starts_with("delete-") || call == "deploy"));
    assert!(
        retried.is_ok(),
        "cleanup discovery retries without a new chain event"
    );
    assert!(alive_after_retry);
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.starts_with("find:"))
            .count(),
        2
    );
    assert!(calls.contains(&"delete-machine:unused-machine".into()));
    assert!(calls.contains(&"delete-image:old-image".into()));
    assert_eq!(own.machine_ids, vec!["123"]);
    assert_eq!(own.image_ids, vec!["456"]);
    assert_eq!(foreign.machine_ids, vec!["foreign-machine"]);
    assert_eq!(foreign.image_ids, vec!["foreign-image"]);
    assert!(!calls.iter().any(|call| call == "deploy"
        || call == "delete-machine:123"
        || call == "delete-image:456"));
    assert!(chain.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn round5_all_success_results_protect_their_machine_and_image() {
    let (chain, _) = successful_result().await;
    let mut second = chain.snapshot.lock().unwrap().results[0].clone();
    second.attempt += 1;
    second.image_id_sha256 = Sha256::digest(b"789").into();
    chain.snapshot.lock().unwrap().results.push(second);
    let resources = state(vec![]);
    resources.lock().unwrap().labelled.insert(
        crate::orders::order_label(&order_contract(), 1),
        ConsoleResources {
            machine_ids: vec!["123".into()],
            image_ids: vec!["456".into(), "789".into(), "old".into()],
        },
    );
    let restarted = module(resources.clone());
    restarted
        .process_chain(&chain, &chain_inputs())
        .await
        .unwrap();
    let calls = resources.lock().unwrap().calls.clone();
    assert!(calls.contains(&"delete-image:old".into()));
    assert!(!calls.contains(&"delete-image:789".into()));
    assert!(!calls.contains(&"delete-image:456".into()));
    assert!(!calls.contains(&"delete-machine:123".into()));
}

#[tokio::test(start_paused = true)]
async fn round5_worker_retries_open_order_discovery_and_snapshot_errors() {
    for snapshot_failure in [false, true] {
        let resources = state(vec![Attempt::Success]);
        resources.lock().unwrap().fail_find = !snapshot_failure;
        let deployment = module(resources.clone());
        let chain = Arc::new(Chain::new(vec![order(1)]));
        prime_live(&deployment, &chain).await;
        chain
            .fail_snapshot
            .store(snapshot_failure, Ordering::Relaxed);
        let task = tokio::spawn(deployment.clone().run_orders(chain.clone(), chain_inputs()));
        chain.snapshot_seen.notified().await;
        tokio::task::yield_now().await;
        let alive = !task.is_finished();
        resources.lock().unwrap().fail_find = false;
        chain.fail_snapshot.store(false, Ordering::Relaxed);
        tokio::time::advance(RETRY).await;
        tokio::task::yield_now().await;
        let retried = tokio::time::timeout(Duration::from_secs(1), chain.answer_sent.notified())
            .await
            .is_ok();
        task.abort();
        assert!(alive, "transient errors must not terminate the worker");
        assert!(retried, "retry deadline must wake without a new event");
    }
}

#[tokio::test(start_paused = true)]
async fn round5_inactive_registration_after_failed_discovery_waits_without_polling() {
    let resources = state(vec![Attempt::Success]);
    resources.lock().unwrap().fail_find = true;
    let deployment = module(resources.clone());
    let chain = Arc::new(Chain::new(vec![order(1)]));
    prime_live(&deployment, &chain).await;
    let task = tokio::spawn(deployment.clone().run_orders(chain.clone(), chain_inputs()));
    chain.snapshot_seen.notified().await;
    tokio::task::yield_now().await;
    chain.snapshot.lock().unwrap().registration_active = false;
    tokio::time::advance(RETRY).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let before = chain.snapshot_count.load(Ordering::Relaxed);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let after = chain.snapshot_count.load(Ordering::Relaxed);
    task.abort();
    assert_eq!(
        before, after,
        "an expired discovery retry must not poll an inactive registration"
    );
    assert!(resources.lock().unwrap().plans.is_empty());
}

#[tokio::test(start_paused = true)]
async fn acknowledged_second_failure_does_not_skip_due_cleanup_during_attempt_backoff() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Start, Some("123"), Some("455")),
        Attempt::Fail(DeployStep::Start, Some("123"), Some("456")),
    ]);
    s.lock().unwrap().fail_deletes = true;
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    let started = tokio::time::Instant::now();

    step(&m, &c).await;
    c.acknowledge();
    step(&m, &c).await;
    assert_eq!(started.elapsed(), Duration::ZERO);

    // At t=600 cleanup fails, scheduling its own next deadline at t=1200.
    // The second deployment then finishes at t=700, after a simulated wait.
    s.lock().unwrap().deployment_delay = Some(Duration::from_secs(100));
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(started.elapsed(), Duration::from_secs(700));
    assert_eq!(c.sent.lock().unwrap().len(), 2);
    assert_eq!(c.decoded()[1].attempt, 2);
    assert!(matches!(c.decoded()[1].body, AnswerBody::Failure { .. }));
    c.acknowledge();
    step(&m, &c).await;

    // Acknowledging that answer sets the next deployment deadline to t=1300.
    // Its earlier cleanup deadline must still trigger deletion at t=1200.
    let deletion_count = || {
        s.lock()
            .unwrap()
            .calls
            .iter()
            .filter(|call| call.as_str() == "delete-image:455")
            .count()
    };
    let before = deletion_count();
    assert_eq!(before, 1, "old image deletion first attempted at t=600");
    tokio::time::advance(Duration::from_secs(500)).await;
    assert_eq!(started.elapsed(), Duration::from_secs(1200));
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans.len(), 2);
    assert_eq!(
        deletion_count(),
        before + 1,
        "cleanup deadline at t=1200 must run despite next deployment backoff until t=1300"
    );
}

/// The wrapper parks permanently after a finite snapshot budget. This makes a
/// busy retry loop observable without letting the regression hang the runner.
struct UnknownProviderBoundedChain {
    inner: Arc<Chain>,
    reads: std::sync::atomic::AtomicUsize,
}
#[async_trait]
impl DeploymentChain for UnknownProviderBoundedChain {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        let number = self.reads.fetch_add(1, Ordering::Relaxed) + 1;
        if number > 8 {
            return std::future::pending().await;
        }
        tokio::task::yield_now().await;
        self.inner.snapshot().await
    }
    async fn next_event(&self) -> Result<(), String> {
        self.inner.next_event().await
    }
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        self.inner.send(target, answer).await
    }
}

#[tokio::test(start_paused = true)]
async fn review2_unknown_provider_retry_must_not_spin_chain_snapshots() {
    let console = state(vec![]);
    let deployment = module(console.clone());
    let mut missing = order(1);
    missing.provider = "missing".into();
    let chain = Arc::new(Chain::new(vec![missing]));
    step(&deployment, &chain).await;
    assert!(matches!(
        &chain.decoded()[0].body,
        AnswerBody::Failure { code, step: Step::Request, machine_id, image_id }
        if code == "not_found" && machine_id.is_empty() && image_id.is_empty()));
    chain.acknowledge();
    step(&deployment, &chain).await;
    tokio::time::advance(RETRY).await;
    let bounded = Arc::new(UnknownProviderBoundedChain {
        inner: chain.clone(),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let started = tokio::time::Instant::now();
    let worker = tokio::spawn(deployment.run_orders(bounded.clone(), chain_inputs()));
    // The test remains runnable throughout observation, preventing Tokio's
    // paused clock from auto-advancing to a legitimate later retry deadline.
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    worker.abort();
    let _ = worker.await;
    assert_eq!(tokio::time::Instant::now(), started);
    assert_eq!(
        chain.decoded().len(),
        2,
        "the 600-second retry must have run"
    );
    assert_eq!(chain.decoded()[1].attempt, 2);
    assert!(console.lock().unwrap().plans.is_empty());
    assert!(console.lock().unwrap().calls.is_empty());
    let reads = bounded.reads.load(Ordering::Relaxed);
    assert!(
        reads <= 2,
        "no-spin violation: {reads} snapshots without an event or clock advance after the missing-provider retry");
}

/// Lets the other tasks run; the test stays runnable, so the paused clock stays.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

const RELEASE_ADDED: &str = "a new deployment module image has been admitted";

#[tokio::test]
async fn a_newer_module_release_ends_the_module_before_any_order() {
    let console = state(vec![Attempt::Success]);
    let chain = Arc::new(Chain::recovery(vec![order(1)]));
    chain.snapshot.lock().unwrap().module_release = Some([0x72; 32]);
    let ended = tokio::time::timeout(
        Duration::from_secs(5),
        crate::runtime::serve_orders(
            module(console.clone()),
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
            chain.clone(),
            chain_inputs(),
            std::future::pending(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(ended, Err(RELEASE_ADDED.to_owned()));
    assert!(console.lock().unwrap().calls.is_empty());
    assert!(chain.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_running_module_release_does_not_end_the_module() {
    let chain = Chain::new(vec![order(1)]);
    chain.snapshot.lock().unwrap().module_release = Some([0x71; 32]);
    step(&module(state(vec![Attempt::Success])), &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

/// A worker in the attempt of order 1, which runs for an hour.
async fn attempting(
    chain: &Arc<Chain>,
    attempts: Vec<Attempt>,
) -> (
    Arc<Deployment>,
    Arc<Mutex<State>>,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let console = state(attempts);
    console.lock().unwrap().deployment_delay = Some(Duration::from_secs(3600));
    let deployment = module(console.clone());
    prime_live(&deployment, chain).await;
    let worker = tokio::spawn(deployment.clone().run_orders(chain.clone(), chain_inputs()));
    settle().await;
    assert_eq!(console.lock().unwrap().plans.len(), 1);
    (deployment, console, worker)
}

#[tokio::test(start_paused = true)]
async fn a_newer_module_release_followed_during_an_attempt_ends_the_module_at_once() {
    let chain = Arc::new(Chain::new(vec![order(1)]));
    let (_, _, worker) = attempting(&chain, vec![Attempt::Success]).await;
    let started = tokio::time::Instant::now();
    chain.snapshot.lock().unwrap().module_release = Some([0x72; 32]);
    chain.event.notify_one();
    let ended = tokio::time::timeout(Duration::from_secs(1), worker).await;
    assert_eq!(ended.unwrap().unwrap(), Err(RELEASE_ADDED.to_owned()));
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert!(chain.sent.lock().unwrap().is_empty());
}

const CRITICAL_NITRO_CHANGE: &str = "a critical nitro change has passed since the start";

#[tokio::test(start_paused = true)]
async fn a_critical_nitro_change_ends_the_module_once_it_passes_after_the_start() {
    let deployment = module(state(vec![]));
    let chain = Chain::new(vec![]);
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        snapshot.block_time = 100;
        // D1: before the start, at the start, and later than it.
        snapshot.critical_nitro = vec![50, 100, 150];
    }
    let inputs = chain_inputs();
    let read = || deployment.process_chain(&chain, &inputs);
    assert_eq!(read().await, Ok(()));
    chain.snapshot.lock().unwrap().block_time = 149;
    assert_eq!(read().await, Ok(()), "the change has not passed yet");
    chain.snapshot.lock().unwrap().block_time = 150;
    assert_eq!(read().await, Err(CRITICAL_NITRO_CHANGE.to_owned()));
}

/// A WASM whose one data segment holds the `tee.policy.v1` record of `json`.
fn verifier_executable(json: &str) -> Vec<u8> {
    let mut record = b"tee.policy.v1\0".to_vec();
    record.extend((json.len() as u32).to_le_bytes());
    record.extend(json.as_bytes());
    let mut data = vec![1, 0, 0x41, 0, 0x0b, record.len() as u8];
    data.extend(&record);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend([11, data.len() as u8]);
    wasm.extend(&data);
    wasm
}

/// K4, T §15: a clean module before owner binding opens the Nitro verifier
/// contract's current native selection, which reuses an existing blob, from
/// its packaged executable and, with no historical `tee.policy` notice, ends
/// at that opening's critical `effective_at`, not before.
#[tokio::test(start_paused = true)]
async fn k4_the_packaged_opening_of_the_current_selection_sets_the_critical_nitro_cutoff() {
    let wasm = verifier_executable(
        r#"{"critical":true,"current":{},"effective_at":"150","previous":{},"scope":"nitro:*:*"}"#,
    );
    let code_hash = *blake3::hash(&wasm).as_bytes();
    let target = SyntheticSnp::new();
    let release = Sha256::digest(IMAGE).into();
    let deployment = unbound_with_executables(
        state(vec![]),
        target.policy(release),
        target.collateral(),
        NOW,
        vec![wasm],
    );
    let chain = Chain::new(vec![]);
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        snapshot.block_time = 100;
        snapshot.nitro_selection = Some(code_hash);
    }
    let inputs = chain_inputs();
    let read = || deployment.process_chain(&chain, &inputs);
    assert_eq!(read().await, Ok(()));
    chain.snapshot.lock().unwrap().block_time = 149;
    assert_eq!(read().await, Ok(()), "the previous rule before the cutoff");
    chain.snapshot.lock().unwrap().block_time = 150;
    assert_eq!(read().await, Err(CRITICAL_NITRO_CHANGE.to_owned()));
}

/// K4: a selection without a packaged executable of its code hash, or with
/// an opening of another platform, is unresolved: the view is refused.
#[tokio::test(start_paused = true)]
async fn k4_an_unresolved_or_incompatible_nitro_selection_refuses_the_view() {
    let snp = verifier_executable(
        r#"{"critical":false,"current":{},"effective_at":"1","previous":{},"scope":"snp:*:*"}"#,
    );
    let target = SyntheticSnp::new();
    let release: [u8; 32] = Sha256::digest(IMAGE).into();
    for selected in [[9; 32], *blake3::hash(&snp).as_bytes()] {
        let deployment = unbound_with_executables(
            state(vec![]),
            target.policy(release),
            target.collateral(),
            NOW,
            vec![snp.clone()],
        );
        let chain = Chain::new(vec![]);
        chain.snapshot.lock().unwrap().nitro_selection = Some(selected);
        let read = deployment.process_chain(&chain, &chain_inputs()).await;
        assert!(read.is_err_and(|error| error != CRITICAL_NITRO_CHANGE));
    }
}

/// K4, T §15: packaged bytes without their valid opening, such as a record
/// only in a custom section, fail the module closed at construction.
#[test]
fn k4_a_packaged_executable_without_its_opening_is_refused() {
    let json =
        br#"{"critical":false,"current":{},"effective_at":"1","previous":{},"scope":"nitro:*:*"}"#;
    let mut record = b"tee.policy.v1\0".to_vec();
    record.extend((json.len() as u32).to_le_bytes());
    record.extend(json);
    let mut custom = b"\0asm\x01\0\0\0".to_vec();
    custom.extend([0, record.len() as u8 + 2, 1, b'x']);
    custom.extend(&record);
    let target = SyntheticSnp::new();
    let release: [u8; 32] = Sha256::digest(IMAGE).into();
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        unbound_with_executables(
            state(vec![]),
            target.policy(release),
            target.collateral(),
            NOW,
            vec![custom],
        )
    }));
    assert!(built.is_err(), "construction refuses the executable");
}

#[tokio::test(start_paused = true)]
async fn a_critical_nitro_change_followed_during_an_attempt_ends_the_module_at_once() {
    let chain = Arc::new(Chain::new(vec![order(1)]));
    let (_, _, worker) = attempting(&chain, vec![Attempt::Success]).await;
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        // Later than the module's start, the default first view's block time.
        snapshot.block_time = crate::orders::INGRESS_LIFETIME_S + 10;
        snapshot.critical_nitro = vec![crate::orders::INGRESS_LIFETIME_S + 10];
    }
    chain.event.notify_one();
    let ended = tokio::time::timeout(Duration::from_secs(1), worker).await;
    assert_eq!(
        ended.unwrap().unwrap(),
        Err(CRITICAL_NITRO_CHANGE.to_owned())
    );
    assert!(chain.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_event_view_is_followed_during_an_attempt_and_its_orders_run_next() {
    let chain = Arc::new(Chain::new(vec![order(1)]));
    chain.snapshot.lock().unwrap().challenge_s = Some(10);
    let (deployment, console, worker) =
        attempting(&chain, vec![Attempt::Success, Attempt::SuccessOn("124")]).await;
    let is_fresh = || deployment.event_view.lock().unwrap().is_fresh();
    assert!(is_fresh());
    tokio::time::advance(Duration::from_secs(11)).await;
    assert!(!is_fresh());
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        snapshot.block_height = 1;
        snapshot.event_count = 1;
        snapshot.orders.push(order(2));
    }
    chain.event.notify_one();
    settle().await;
    assert!(is_fresh());
    assert_eq!(console.lock().unwrap().plans.len(), 1);
    tokio::time::advance(Duration::from_secs(3600)).await;
    settle().await;
    worker.abort();
    let answered: Vec<_> = chain.decoded().iter().map(|answer| answer.order).collect();
    assert_eq!(answered, [1, 2]);
    assert_eq!(console.lock().unwrap().max_active, 1);
}

#[tokio::test(start_paused = true)]
async fn a_recheck_during_an_attempt_is_sent_once_after_it() {
    for follows_an_event in [false, true] {
        let chain = Arc::new(Chain::new(vec![order(1)]));
        let (deployment, _, worker) = attempting(&chain, vec![Attempt::Success]).await;
        let machine = Machine {
            machine_id: "124".into(),
            address: MACHINE_ADDRESS.into(),
            running: true,
            image_id: Some("457".into()),
        };
        let certified = deployment
            .certify(
                "dummy",
                &crate::tests::support::unused_session(),
                machine,
                None,
            )
            .await;
        let queued = certified.and_then(|certified| {
            deployment.queue_recheck([0x3a; 64], &certified, "124".into(), "457".into())
        });
        assert!(queued.is_ok());
        if follows_an_event {
            chain.event.notify_one();
        }
        settle().await;
        assert!(chain.sent.lock().unwrap().is_empty());
        let answered = || {
            chain
                .decoded()
                .iter()
                .map(|answer| answer.order)
                .collect::<Vec<_>>()
        };
        tokio::time::advance(Duration::from_secs(3600)).await;
        settle().await;
        assert_eq!(answered(), [1, 0]);
        tokio::time::advance(RETRY).await;
        settle().await;
        worker.abort();
        assert_eq!(
            answered(),
            [1, 0],
            "neither answer is resent on silence (D2, D3)"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn recheck_lineage_is_unique_after_deduplicating_identical_successes() {
    let s = state(vec![Attempt::SuccessOn("124")]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    c.acknowledge();
    step(&m, &c).await;
    assert_eq!(m.delivered_to("dummy", "124"), Some([0x39; 64]));
    assert_eq!(m.delivered_to("dummy", "125"), None);
    // An identical order event and success result are one lineage.
    {
        let mut snapshot = c.snapshot.lock().unwrap();
        let result = snapshot.results[0].clone();
        snapshot.results.push(result);
        snapshot.orders.push(order(1));
    }
    step(&m, &c).await;
    assert_eq!(m.delivered_to("dummy", "124"), Some([0x39; 64]));
    // A second paid order with a success for the same machine makes the lineage ambiguous.
    {
        let mut snapshot = c.snapshot.lock().unwrap();
        let mut second = order(2);
        second.wallet = [0x3a; 64];
        let mut result = snapshot.results[0].clone();
        result.order = 2;
        result.wallet = second.wallet;
        snapshot.orders.push(second);
        snapshot.results.push(result);
    }
    step(&m, &c).await;
    assert_eq!(m.delivered_to("dummy", "124"), None);
}

#[tokio::test(start_paused = true)]
async fn a_failed_read_during_an_attempt_is_repeated_after_deploy_retry() {
    let chain = Arc::new(Chain::new(vec![order(1)]));
    let (_, console, worker) = attempting(&chain, vec![Attempt::Success]).await;
    chain.fail_snapshot.store(true, Ordering::Relaxed);
    chain.event.notify_one();
    settle().await;
    let reads = chain.snapshot_count.load(Ordering::Relaxed);
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(chain.snapshot_count.load(Ordering::Relaxed), reads);
    for read in 1..=2 {
        tokio::time::advance(if read == 1 {
            Duration::from_secs(1)
        } else {
            RETRY
        })
        .await;
        settle().await;
        assert_eq!(chain.snapshot_count.load(Ordering::Relaxed), reads + read);
        chain.fail_snapshot.store(false, Ordering::Relaxed);
    }
    tokio::time::advance(RETRY).await;
    settle().await;
    worker.abort();
    assert_eq!(
        chain.snapshot_count.load(Ordering::Relaxed),
        reads + 2,
        "a read that succeeded is repeated only on an event"
    );
    assert_eq!(console.lock().unwrap().plans.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_read_with_fewer_events_keeps_the_accepted_view_for_outstanding_work() {
    let deployment = module(state(vec![Attempt::Success]));
    let chain = Chain::new(vec![order(1)]);
    chain.snapshot.lock().unwrap().event_count = 2;
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    // A proved refusal (D3), which the accepted view keeps.
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        snapshot.answer_refusals = vec![(1, NOT_ACTIVE)];
        snapshot.event_count = 2;
    }
    step(&deployment, &chain).await;
    let accepted = chain.snapshot.lock().unwrap().clone();
    *chain.snapshot.lock().unwrap() = ChainSnapshot {
        event_count: 1,
        module_release: Some([0x72; 32]),
        ..Default::default()
    };
    tokio::time::advance(RETRY).await;
    step(&deployment, &chain).await;
    assert_eq!(
        chain.sent.lock().unwrap().len(),
        2,
        "the refused answer is sent again from the accepted view"
    );
    *chain.snapshot.lock().unwrap() = ChainSnapshot {
        event_count: 3,
        module_release: Some([0x72; 32]),
        ..accepted
    };
    assert_eq!(
        deployment.process_chain(&chain, &chain_inputs()).await,
        Err(RELEASE_ADDED.to_owned())
    );
}

/// M D4: only a proved `not_active` refusal lets the same answer go again; `unauthorized`,
/// `malformed` and `bad_answer` (V12) are never sent again by waiting.
#[tokio::test(start_paused = true)]
async fn only_a_not_active_refusal_lets_the_same_answer_go_again() {
    for (status, expected) in [(NOT_ACTIVE, 2), (1001, 1), (1002, 1), (1103, 1)] {
        let deployment = module(state(vec![Attempt::Success]));
        let chain = Chain::new(vec![order(1)]);
        step(&deployment, &chain).await;
        chain.snapshot.lock().unwrap().answer_refusals = vec![(1, status)];
        step(&deployment, &chain).await;
        tokio::time::advance(RETRY).await;
        step(&deployment, &chain).await;
        tokio::time::advance(RETRY).await;
        step(&deployment, &chain).await;
        assert_eq!(
            chain.sent.lock().unwrap().len(),
            expected,
            "status {status}"
        );
    }
}

/// M D4: of two answers in flight to one destination, a refusal that is not retryable stops only
/// its own answer, and nothing else is sent.
#[tokio::test(start_paused = true)]
async fn a_bad_answer_refusal_of_one_of_two_answers_in_flight_resends_nothing() {
    let deployment = module(state(vec![Attempt::Success, Attempt::Success]));
    let chain = Chain::new(vec![order(1), order(2)]);
    step(&deployment, &chain).await;
    chain.snapshot.lock().unwrap().answer_refusals = vec![(2, 1103)];
    step(&deployment, &chain).await;
    tokio::time::advance(RETRY).await;
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
}

fn earlier_wallet() -> [u8; 64] {
    [0x51; 64]
}

/// M D3 restart: an earlier module wallet of the operator (V8 `tee.module.active`) holds an
/// answer to the order; the order stays pending while that history is unknown and while the
/// answer has no native outcome.
#[tokio::test(start_paused = true)]
async fn a_restart_keeps_an_order_pending_while_an_earlier_answer_is_unknown() {
    let deployment = module(state(vec![]));
    let chain = Chain::recovery(vec![order(1)]);
    let earlier = PriorSend {
        operator: OPERATOR,
        order: 1,
        wallet: order(1).wallet,
        answer_sha256: [0x4b; 32],
        refusal: None,
    };
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        snapshot.block_time = 1_000;
        snapshot.prior_module_wallets = vec![(earlier_wallet(), OPERATOR)];
        snapshot.prior_sends = None;
    }
    // The history of the earlier wallet is not established.
    step(&deployment, &chain).await;
    assert!(chain.sent.lock().unwrap().is_empty(), "no proved history");
    chain.snapshot.lock().unwrap().prior_sends = Some(vec![earlier.clone()]);
    chain.snapshot.lock().unwrap().block_time = 1_000 + 300;
    step(&deployment, &chain).await;
    assert!(
        chain.sent.lock().unwrap().is_empty(),
        "the earlier answer is unknown"
    );
    // Its proved refusal resolves it; only then the restart answer goes.
    chain.snapshot.lock().unwrap().prior_sends = Some(vec![PriorSend {
        refusal: Some(1103),
        ..earlier
    }]);
    step(&deployment, &chain).await;
    let decoded = chain.decoded();
    assert_eq!(decoded.len(), 1);
    assert!(matches!(&decoded[0].body, AnswerBody::Failure { code, .. } if code == "restarted"));
}

/// M D3: without the native history of the earlier wallets an interrupted paid order gets no
/// `restarted`, no new attempt and no funded send, across further reads and however much time
/// passes; no visible earlier wallet is no proof of its absence.
#[tokio::test(start_paused = true)]
async fn a_restart_without_coverage_keeps_the_interrupted_order_pending() {
    let console = state(vec![Attempt::Success]);
    console.lock().unwrap().labelled.insert(
        crate::orders::order_label(&order_contract(), 1),
        ConsoleResources {
            machine_ids: vec!["123".into()],
            image_ids: vec!["455".into()],
        },
    );
    let deployment = module(console.clone());
    let chain = Chain::recovery(vec![order(1)]);
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        snapshot.prior_sends = None;
    }
    for _ in 0..3 {
        step(&deployment, &chain).await;
        tokio::time::advance(RETRY).await;
    }
    assert!(chain.sent.lock().unwrap().is_empty(), "no answer");
    assert!(
        !console
            .lock()
            .unwrap()
            .calls
            .iter()
            .any(|call| call == "deploy"),
        "no attempt"
    );
    // The native history read: the interrupted attempt is answered once.
    chain.snapshot.lock().unwrap().prior_sends = Some(vec![]);
    step(&deployment, &chain).await;
    step(&deployment, &chain).await;
    let decoded = chain.decoded();
    assert_eq!(decoded.len(), 1);
    assert!(
        matches!(&decoded[0].body, AnswerBody::Failure { code, step: Step::Start, .. } if code == "restarted")
    );
}

/// M D3: an earlier module wallet of another operator does not hold the orders of this one.
#[tokio::test(start_paused = true)]
async fn an_earlier_module_wallet_of_another_operator_does_not_hold_the_order() {
    let deployment = module(state(vec![]));
    let chain = Chain::recovery(vec![order(1)]);
    chain.snapshot.lock().unwrap().prior_module_wallets = vec![(earlier_wallet(), [0x44; 32])];
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

/// M D3: the exact `deploy_answer` of a proved earlier W1 input (`prove_event_message`) and the
/// refusal with its nonce; another target, method or emitter is not such an answer.
#[test]
fn an_earlier_send_is_read_from_its_proved_w1_input() {
    use crate::tests::daughter_answer::{daughter, success};
    let nitro = chain_inputs().nitro_verifier;
    let wallet = earlier_wallet();
    let bytes = answer::encode(&answer::Answer {
        module_pubkey: [0x61; 32],
        module_release_id: [0x62; 32],
        wallet: order(1).wallet,
        order: 1,
        attempt: 2,
        delete_failures: vec![],
        body: AnswerBody::Failure {
            code: "restarted".into(),
            step: Step::Request,
            machine_id: String::new(),
            image_id: String::new(),
        },
    })
    .unwrap();
    let envelope = DeployAnswer {
        nitro_verifier: nitro,
        answer: bytes.clone(),
        answer_sig: [0x63; 64],
        relay: None,
    };
    // The native body is the ABI length and the wallet arguments, as the module signs it.
    let native = |envelope: &DeployAnswer, to: &[u8; 64], method: &str| {
        let arguments = crate::local_stand::send_args(to, method, 0, 7, &envelope.body());
        [&(arguments.len() as u32).to_le_bytes()[..], &arguments].concat()
    };
    let input_of = |body: Vec<u8>| tee_event_proof::Inbound {
        hash: [0; 32],
        source: None,
        destination: (
            wallet[..32].try_into().unwrap(),
            wallet[32..].try_into().unwrap(),
        ),
        signer: Some([0x61; 32]),
        method_id: 0,
        deploy: false,
        body,
        event_index: 0,
    };
    let input = |to: &[u8; 64], method: &str| input_of(native(&envelope, to, method));
    let event = |emitter: &[u8; 64]| tee_event_proof::Event {
        block_id: String::new(),
        src_dapp_id: hex::encode(&emitter[..32]),
        src_account: hex::encode(&emitter[32..]),
        tx_hash: String::new(),
        lt: "1".into(),
        time: 0,
        seq: 0,
        kind: "external".into(),
        event_class: String::new(),
        event_name: "tee.wallet.sent".into(),
        topics: vec![],
        fields: vec![tee_event_proof::EventField {
            name: "nonce".into(),
            kind: "u64".into(),
            value: Some("77".into()),
        }],
    };
    let read = |event, inbound| {
        prior_send(
            &event,
            &inbound,
            &wallet,
            &nitro,
            OPERATOR,
            &[(76, 1), (77, 1003)],
        )
    };
    assert_eq!(
        read(event(&wallet), input(&nitro, "tee.deploy_answer")),
        Some(PriorSend {
            operator: OPERATOR,
            order: 1,
            wallet: order(1).wallet,
            answer_sha256: Sha256::digest(&bytes).into(),
            refusal: Some(1003),
        })
    );
    assert_eq!(
        read(event(&wallet), input(&[0x70; 64], "tee.deploy_answer")),
        None
    );
    assert_eq!(read(event(&wallet), input(&nitro, "sell")), None);
    // A daughter's delivery (TDA2 mode 0) is such an answer; its recheck (mode 1) is not.
    for mode in [0, 1] {
        let bytes = answer::encode_daughter(&success(), &daughter(mode)).unwrap();
        let envelope = DeployAnswer {
            answer: bytes.clone(),
            ..envelope.clone()
        };
        let inbound = input_of(native(&envelope, &nitro, "tee.deploy_answer"));
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(
            read(event(&wallet), inbound).map(|send| (send.order, send.answer_sha256)),
            (mode == 0).then_some((7, digest))
        );
    }
    assert_eq!(
        read(event(&[0x71; 64]), input(&nitro, "tee.deploy_answer")),
        None
    );
}

/// M D3 (revised): the native history of the earlier wallets, complete with no unresolved
/// answer, decides the restart at once; no ingress bound or chain time withholds it.
#[tokio::test(start_paused = true)]
async fn a_read_native_history_decides_the_restart_without_a_timer() {
    let deployment = module(state(vec![]));
    let chain = Chain::recovery(vec![order(1)]);
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        snapshot.block_time = 900;
        snapshot.prior_module_wallets = vec![(earlier_wallet(), OPERATOR)];
        snapshot.prior_sends = Some(vec![]);
    }
    step(&deployment, &chain).await;
    step(&deployment, &chain).await;
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

/// M D3: an earlier answer sent without a native outcome keeps the order pending, however
/// late the chain time.
#[tokio::test(start_paused = true)]
async fn an_earlier_answer_in_internal_delivery_stays_pending_after_the_ingress_bound() {
    let deployment = module(state(vec![]));
    let chain = Chain::recovery(vec![order(1)]);
    {
        let mut snapshot = chain.snapshot.lock().unwrap();
        snapshot.block_time = 100_000;
        snapshot.prior_module_wallets = vec![(earlier_wallet(), OPERATOR)];
        snapshot.prior_sends = Some(vec![PriorSend {
            operator: OPERATOR,
            order: 1,
            wallet: order(1).wallet,
            answer_sha256: [0x4b; 32],
            refusal: None,
        }]);
    }
    step(&deployment, &chain).await;
    assert!(chain.sent.lock().unwrap().is_empty());
}

/// Market D3/D4: a due discovery retry whose provider has no active session waits for the
/// next `DEPLOY_RETRY` interval; the worker does not read the chain without pause.
#[tokio::test(start_paused = true)]
async fn a_due_discovery_retry_without_credentials_waits_for_the_d3_interval() {
    let s = state(vec![]);
    s.lock().unwrap().fail_find = true;
    let m = module(s.clone());
    let c = Arc::new(Chain::recovery(vec![order(1)]));
    step(&m, &c).await;
    assert!(c.sent.lock().unwrap().is_empty());
    *m.providers["dummy"].session.write().unwrap() = None;
    tokio::time::advance(RETRY + Duration::from_secs(1)).await;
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
    assert!(after <= before + 1, "{before} -> {after} chain reads");
}

/// Test builds: an open order of a release that this module does not package gets its one
/// failure answer. It takes no interval of the machine, so a later order deploys at once, and its
/// failed listing does not shorten the interval of that order.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_order_of_an_unpackaged_release_takes_no_interval_and_is_answered_once() {
    use crate::orders::MACHINE_INTERVAL;
    let s = state(vec![Attempt::Success; 2]);
    let m = pinned_module(s.clone());
    m.on_network.store(true, Ordering::Relaxed);
    let unpackaged = DeployOrder {
        release_id: [0x99; 32],
        ..order(1)
    };
    let c = Chain::new(vec![unpackaged]);
    step(&m, &c).await;
    let decoded = c.decoded();
    assert_eq!((decoded.len(), decoded[0].order), (1, 1));
    assert!(matches!(&decoded[0].body, AnswerBody::Failure { code, .. } if code == "not_found"));
    c.acknowledge();
    for _ in 0..2 {
        tokio::time::advance(MACHINE_INTERVAL * 2 / 3).await;
        step(&m, &c).await;
    }
    c.snapshot.lock().unwrap().orders.push(order(2));
    step(&m, &c).await;
    assert_eq!(s.lock().unwrap().plans, [json!({"server_id":123})]);
    assert!(matches!(c.decoded()[1].body, AnswerBody::Success { .. }));
    c.acknowledge();
    c.snapshot.lock().unwrap().orders.push(order(3));
    for (fails, deployed) in [(true, 1), (false, 1), (false, 2)] {
        s.lock().unwrap().fail_find = fails;
        tokio::time::advance(MACHINE_INTERVAL / 3).await;
        step(&m, &c).await;
        assert_eq!(s.lock().unwrap().plans.len(), deployed);
    }
    c.acknowledge();
    for _ in 0..12 {
        tokio::time::advance(MACHINE_INTERVAL / 3).await;
        step(&m, &c).await;
    }
    let orders: Vec<_> = c.decoded().iter().map(|answer| answer.order).collect();
    assert_eq!(orders, [1, 2, 3]);
}

/// A delivery that the network did not execute is sent again while no order of another provider
/// counts as a later use of this pinned machine.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_pinned_machine_beside_others_repeats_an_unexecuted_delivery() {
    let machines = [("shared", 123), ("sandbox", 124), ("own", 125)];
    let m = pinned_modules(state(vec![Attempt::Success; 3]), &machines);
    m.on_network.store(true, Ordering::Relaxed);
    // Neither the first nor the last of the module's providers.
    let c = Chain::new(vec![DeployOrder {
        provider: "sandbox".into(),
        ..order(1)
    }]);
    let refused = crate::orders::SendFailure::NotExecuted("MESSAGE_REJECTED".into());
    *c.send_failure.lock().unwrap() = Some(refused);
    step(&m, &c).await;
    step(&m, &c).await;
    let answers = c.decoded();
    assert_eq!(answers.len(), 2);
    for answer in answers {
        assert_eq!((answer.order, answer.attempt), (1, 1));
        assert!(matches!(answer.body, AnswerBody::Success { .. }));
    }
}

/// The clean-up before an order touches no image of another provider's orders.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn an_order_onto_a_pinned_machine_deletes_no_image_of_another_provider() {
    use crate::orders::MACHINE_INTERVAL;
    let s = state(vec![Attempt::Success; 4]);
    s.lock().unwrap().machine_images = Some(BTreeMap::new());
    let machines = [("shared", 123), ("sandbox", 124), ("own", 125)];
    let m = pinned_modules(s.clone(), &machines);
    m.on_network.store(true, Ordering::Relaxed);
    let c = Chain::new(vec![]);
    for (number, provider) in (1..).zip(["own", "shared", "shared", "shared"]) {
        c.snapshot.lock().unwrap().orders.push(DeployOrder {
            provider: provider.into(),
            ..order(number)
        });
        step(&m, &c).await;
        c.acknowledge();
        tokio::time::advance(MACHINE_INTERVAL).await;
    }
    assert_eq!(s.lock().unwrap().plans.len(), 4);
    let calls = s.lock().unwrap().calls.clone();
    let deleted: Vec<_> = calls.iter().filter(|c| c.starts_with("delete-")).collect();
    assert_eq!(deleted, ["delete-image:123-1"]);
}

/// Replay the module's proved frames into an empty view, including after a restart.
#[test]
fn the_bridge_upgrade_keeps_order_53_visible() {
    use tee_seller::network::{EventProof, Start};
    let path = std::path::Path::new("../../shellnet/network");
    let facts = include_bytes!("../../../../shellnet/network/network.json");
    let read = |file: &str| {
        serde_json::from_slice::<serde_json::Value>(
            &std::fs::read(format!("../tee-event-proof/tests/fixtures/{file}.json")).unwrap(),
        )
        .unwrap()
    };
    for _ in 0..2 {
        let start = Start::read(facts, path, path).unwrap();
        let mut view = ChainSnapshot::default();
        for i in [1, 2, 5, 11] {
            let block = read(&format!("block{i}"));
            let row = read(&format!("row{i}"));
            let record = start.proof.record(&row, &block).unwrap();
            crate::events::decode_event(&record, &chain_inputs(), None, &mut view).unwrap();
        }
        assert!(view.orders.iter().any(|order| order.order == 53));
    }
}
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn independent_providers_start_while_another_attempt_hangs() {
    for (first, second) in [("sandbox", "own"), ("own", "sandbox")] {
        let s = state(vec![Attempt::Hang("123"), Attempt::SuccessOn("124")]);
        let m = pinned_modules(s.clone(), &[(first, 123), (second, 124), ("alias", 123)]);
        m.on_network.store(true, Ordering::Relaxed);
        let c = Arc::new(Chain::new(vec![DeployOrder {
            provider: first.into(),
            ..order(1)
        }]));
        prime_live(&m, &c).await;
        let worker = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
        settle().await;
        assert_eq!(s.lock().unwrap().plans.len(), 1);
        for (number, provider) in [(2, first), (3, second), (4, "alias")] {
            c.snapshot.lock().unwrap().orders.push(DeployOrder {
                provider: provider.into(),
                ..order(number)
            });
        }
        c.event.notify_one();
        settle().await;
        worker.abort();
        assert_eq!(
            s.lock().unwrap().plans,
            [json!({"server_id":123}), json!({"server_id":124})]
        );
        assert_eq!(c.decoded().iter().map(|a| a.order).collect::<Vec<_>>(), [3]);
    }
}

/// D4: the provider retry deadline belongs to the failed machine. Another
/// machine stays in its first attempt across that deadline.
#[cfg(feature = "test-certificates")]
#[tokio::test(start_paused = true)]
async fn a_request_retry_runs_while_a_second_machine_is_still_booting() {
    let s = state(vec![
        Attempt::Fail(DeployStep::Request, None, None),
        Attempt::Hang("124"),
        Attempt::SuccessOn("123"),
    ]);
    let m = pinned_modules(s.clone(), &[("own", 123), ("sandbox", 124)]);
    m.on_network.store(true, Ordering::Relaxed);
    let c = Arc::new(Chain::new(vec![DeployOrder {
        provider: "own".into(),
        ..order(1)
    }]));
    prime_live(&m, &c).await;
    let worker = tokio::spawn(m.run_orders(c.clone(), chain_inputs()));
    settle().await;
    assert_eq!(c.decoded().len(), 1);
    c.acknowledge();
    c.snapshot.lock().unwrap().orders.push(DeployOrder {
        provider: "sandbox".into(),
        ..order(2)
    });
    c.event.notify_one();
    settle().await;
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(s.lock().unwrap().plans.len(), 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    worker.abort();
    assert_eq!(
        s.lock().unwrap().plans,
        [
            json!({"server_id":123}),
            json!({"server_id":124}),
            json!({"server_id":123})
        ]
    );
    let results = c.decoded();
    assert_eq!(results.len(), 2);
    assert_eq!(results[1].order, 1);
    assert!(matches!(results[1].body, AnswerBody::Success { .. }));
}
