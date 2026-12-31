//! V8, D1: the module registers the key of its start through its own Wallet and goes on from the
//! events after every loss and restart.

use super::{
    orders::{state, unbound},
    support::*,
};
use crate::{
    events::decode_event,
    local_stand::tests::{event, Field, EXTERNAL},
    orders::{
        ChainSnapshot, DeployAnswer, DeploymentChain, ModuleCall, SendFailure, NOT_ACTIVE,
        OUT_OF_FUEL,
    },
    Deployment,
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use tee_seller::avm_events::Event;

const START: u64 = 1_000;
const CHALLENGE_S: u64 = 600;

/// What the chain makes of the next call.
#[derive(Clone, Copy, PartialEq)]
enum Fate {
    /// It runs; the verifier records this result.
    Runs(u64),
    /// It runs, and its answer is lost.
    Lost,
    /// Its answer is lost and it never runs.
    Vanishes,
    /// The verifier refuses the call itself.
    Refused(u64),
    /// Nothing was sent.
    NotSent,
    /// The Wallet itself refuses it, without an event.
    WalletRefused,
}

struct Ledger {
    events: Mutex<Vec<Event>>,
    time: Mutex<u64>,
    fates: Mutex<Vec<Fate>>,
    calls: Mutex<Vec<ModuleCall>>,
    vanished: Mutex<Vec<u64>>,
    refused: Mutex<Vec<ModuleCall>>,
    reads: Mutex<usize>,
}

impl Ledger {
    fn new() -> Self {
        let times = [
            ("challenge_s", Field::Number(CHALLENGE_S)),
            ("registration_s", Field::Number(86_400)),
        ];
        let nitro = chain_inputs().nitro_verifier;
        Self {
            events: Mutex::new(vec![event(nitro, EXTERNAL, "tee.verifier.times", &times)]),
            time: Mutex::new(START),
            fates: Mutex::default(),
            calls: Mutex::default(),
            vanished: Mutex::default(),
            refused: Mutex::default(),
            reads: Mutex::default(),
        }
    }
    fn push(&self, emitter: [u8; 64], name: &str, fields: &[(&str, Field)]) {
        let event = event(emitter, EXTERNAL, name, fields);
        self.events.lock().unwrap().push(event);
    }
    fn wallet() -> [u8; 64] {
        chain_inputs().wallet_of(&chain_inputs().module_id())
    }
    /// The operator installs the key of this start (W1).
    fn install(&self, key: [u8; 32], generation: u64) {
        let owner = tee_market_api::k1::multisig(&chain_inputs().shared());
        self.push(
            Self::wallet(),
            tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
            &[
                ("deployment_nonce", Field::Data(&[0; 32])),
                ("generation", Field::Number(generation)),
                ("migrate_boosts", Field::Number(0)),
                ("operational_key", Field::Data(&key)),
                ("owner", Field::Address(owner.0)),
                ("version", Field::Number(1)),
                ("wallet_id", Field::Data(&chain_inputs().module_id())),
            ],
        );
    }
    fn fates(&self, fates: &[Fate]) {
        *self.fates.lock().unwrap() = fates.to_vec();
    }
    fn pass(&self, seconds: u64) {
        *self.time.lock().unwrap() += seconds;
    }
    fn methods(&self) -> Vec<&'static str> {
        let calls = self.calls.lock().unwrap();
        calls
            .iter()
            .map(|call| call.method.strip_prefix("tee.").unwrap())
            .collect()
    }
    async fn view(&self) -> ChainSnapshot {
        self.snapshot().await.unwrap()
    }
    fn run(&self, call: &ModuleCall, code: u64) {
        let nitro = chain_inputs().nitro_verifier;
        let caller = Self::wallet();
        let now = *self.time.lock().unwrap();
        if call.method == "tee.challenge" {
            assert_eq!(&call.body[4..], b"{}");
            let number = self.calls.lock().unwrap().len() as u8;
            let fields = [
                ("caller", Field::Data(&caller)),
                ("expires_at", Field::Number(now + CHALLENGE_S)),
                ("nonce", Field::Data(&[number; 32])),
            ];
            return self.push(nitro, "tee.challenge", &fields);
        }
        let body: Value = serde_json::from_slice(&call.body[4..]).unwrap();
        let (_, view) = (now, self.decoded());
        let challenge = view.challenge.unwrap();
        assert!(now < challenge.expires_at);
        let authority = view.module_authority.unwrap();
        // V8: the proof of the installed key for exactly this challenge and this binding.
        let binding = hex::decode(body["binding"]["binding_hash"].as_str().unwrap()).unwrap();
        let digest = Sha256::digest([&challenge.nonce[..], &binding].concat()).into();
        let proof = &body["module_wallet"];
        assert_eq!(proof["generation"], authority.generation);
        assert_eq!(proof["wallet_id"], hex::encode(authority.wallet_id));
        let signature: [u8; 64] = hex::decode(proof["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        VerifyingKey::from_bytes(&authority.operational_key)
            .unwrap()
            .verify_strict(
                &Sha256::digest(tee_market_api::module_identity::preimage(
                    tee_market_api::module_identity::REGISTRATION,
                    &chain_inputs().shared(),
                    &authority.wallet_id,
                    authority.generation,
                    &digest,
                )),
                &Signature::from_bytes(&signature),
            )
            .unwrap();
        let fields = [
            ("caller", Field::Data(&caller)),
            ("code", Field::Number(code)),
        ];
        self.push(nitro, "tee.verify.result", &fields);
        if code == 0 {
            let operator = authority.owner.0[32..].to_vec();
            self.push(
                caller,
                "tee.module.active_v2",
                &[
                    ("wallet_id", Field::Data(&authority.wallet_id)),
                    ("generation", Field::Number(authority.generation)),
                    ("module_pubkey", Field::Data(&authority.operational_key)),
                    ("nitro_epoch", Field::Number(1)),
                    ("operator", Field::Data(&operator)),
                    ("release_id", Field::Data(&[0x71; 32])),
                ],
            );
        }
    }
    fn decoded(&self) -> ChainSnapshot {
        let mut view = ChainSnapshot::default();
        for event in self.events.lock().unwrap().iter() {
            decode_event(event, &chain_inputs(), Some(Self::wallet()), &mut view).unwrap();
            view.event_count += 1;
        }
        view.block_time = *self.time.lock().unwrap();
        view.block_height = view.block_time;
        view
    }
}

#[async_trait]
impl DeploymentChain for Ledger {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        *self.reads.lock().unwrap() += 1;
        Ok(self.decoded())
    }
    async fn next_event(&self) -> Result<(), String> {
        std::future::pending().await
    }
    async fn wallet_key(&self, _: &[u8; 64], _: u64) -> Result<Option<[u8; 32]>, String> {
        Ok(None)
    }
    async fn send(&self, _: [u8; 64], _: DeployAnswer) -> Result<Option<u64>, SendFailure> {
        unreachable!("a registration sends no answer")
    }
    async fn register(&self, call: &ModuleCall) -> Result<Option<u64>, SendFailure> {
        self.calls.lock().unwrap().push(call.clone());
        let nonce = *self.time.lock().unwrap() * 1_000 + self.calls.lock().unwrap().len() as u64;
        let fate = {
            let mut fates = self.fates.lock().unwrap();
            if fates.is_empty() {
                Fate::Runs(0)
            } else {
                fates.remove(0)
            }
        };
        let lost = Err(SendFailure::Unknown("no answer".into(), Some(nonce)));
        match fate {
            Fate::Runs(code) => self.run(call, code),
            Fate::Lost => {
                self.run(call, 0);
                return lost;
            }
            Fate::Vanishes => {
                self.vanished.lock().unwrap().push(nonce);
                return lost;
            }
            Fate::Refused(status) => {
                let fields = [
                    ("nonce", Field::Number(nonce)),
                    ("status", Field::Number(status)),
                    ("to", Field::Address(chain_inputs().nitro_verifier)),
                ];
                self.push(Self::wallet(), "tee.call.failed", &fields);
            }
            Fate::NotSent => return Err(SendFailure::NotExecuted("no money".into())),
            Fate::WalletRefused => {
                self.vanished.lock().unwrap().push(nonce);
                self.refused.lock().unwrap().push(call.clone());
            }
        }
        Ok(Some(nonce))
    }
    async fn wallet_refused(&self, call: &ModuleCall) -> Result<bool, String> {
        Ok(self.refused.lock().unwrap().contains(call))
    }
    async fn never_ran(&self, nonce: u64) -> Result<bool, String> {
        Ok(self.vanished.lock().unwrap().contains(&nonce))
    }
}

/// A start of the module, bound to the owner of its Wallet, with the key of `seed`.
fn start(seed: u8) -> Arc<Deployment> {
    let mut module = unbound(state(vec![]));
    let core = &mut Arc::get_mut(&mut module).unwrap().core;
    core.set_test_signing_key(&[seed; 32]);
    let owner = tee_market_api::k1::multisig(&chain_inputs().shared()).0;
    let parts = [&owner[..32], &owner[32..]].map(|part| part.try_into().unwrap());
    let binding = binding_request_to(&super::support::owner(), &module.status(), NETWORK, parts);
    let binding = serde_json::from_value(binding).unwrap();
    module.core.bind_owner(binding).unwrap();
    module
}

/// Reads the view and makes `count` steps, as the worker does with each view.
async fn steps(module: &Deployment, chain: &Ledger, count: usize) {
    for _ in 0..count {
        module
            .read_view(chain, &chain_inputs())
            .await
            .unwrap()
            .unwrap();
        module.register(chain, &chain_inputs()).await;
    }
}

fn refused(module: &Deployment) -> Value {
    module.status()["order_worker"]["registration_refused"].clone()
}

#[tokio::test]
async fn the_module_registers_its_key_through_its_own_wallet_once() {
    let (module, chain) = (start(1), Ledger::new());
    // Without its key in the Wallet it cannot call.
    steps(&module, &chain, 2).await;
    assert!(chain.methods().is_empty());
    chain.install(module.core.signing_pubkey(), 1);
    steps(&module, &chain, 5).await;
    assert_eq!(chain.methods(), ["challenge", "verify"]);
    assert!(chain.view().await.registration_active);
    for call in chain.calls.lock().unwrap().iter() {
        let id = tee_seller::method_id(call.method);
        assert_eq!(call.value, tee_seller::tariff(id));
        assert_ne!(call.value, 0);
    }
}

#[tokio::test]
async fn a_lost_answer_repeats_only_a_call_that_never_ran() {
    use Fate::{Lost, Runs, Vanishes};
    for (fates, wanted) in [
        (vec![Lost, Lost], vec!["challenge", "verify"]),
        (vec![Vanishes], vec!["challenge", "challenge", "verify"]),
        (
            vec![Runs(0), Vanishes],
            vec!["challenge", "verify", "verify"],
        ),
    ] {
        let (module, chain) = (start(1), Ledger::new());
        chain.install(module.core.signing_pubkey(), 1);
        chain.fates(&fates);
        steps(&module, &chain, 4).await;
        // Silence proves nothing before the message has ended.
        assert_eq!(chain.methods().len(), fates.len());
        chain.pass(crate::orders::INGRESS_LIFETIME_S + 2);
        steps(&module, &chain, 4).await;
        assert_eq!(chain.methods(), wanted);
        assert!(chain.view().await.registration_active);
    }
}

/// W1: a report that the Wallet itself refused is paid once. Neither the end of its challenge nor time brings
/// another one.
#[tokio::test]
async fn a_registration_that_the_wallet_refused_stands_and_says_so() {
    let (module, chain) = (start(1), Ledger::new());
    let stopped = |module: &Deployment| {
        let status = module.status();
        status["order_worker"]["registration_stopped"].is_string()
    };
    chain.install(module.core.signing_pubkey(), 1);
    chain.fates(&[Fate::Runs(0), Fate::WalletRefused]);
    steps(&module, &chain, 3).await;
    assert!(!stopped(&module));
    for _ in 0..3 {
        chain.pass(CHALLENGE_S + crate::orders::INGRESS_LIFETIME_S);
        steps(&module, &chain, 3).await;
        assert_eq!(chain.methods(), ["challenge", "verify"]);
        assert!(stopped(&module));
    }
    // P19: a new fact of the Wallet ends the refusal. The challenge has ended by then.
    chain.refused.lock().unwrap().clear();
    steps(&module, &chain, 4).await;
    assert_eq!(
        chain.methods(),
        ["challenge", "verify", "challenge", "verify"]
    );
    assert!(chain.view().await.registration_active);
    assert!(!stopped(&module));
}

/// W1: the key of a new start begins again after such a refusal.
#[tokio::test]
async fn a_new_key_registers_after_a_registration_that_the_wallet_refused() {
    let (module, chain) = (start(1), Ledger::new());
    chain.install(module.core.signing_pubkey(), 1);
    chain.fates(&[Fate::Runs(0), Fate::WalletRefused]);
    steps(&module, &chain, 3).await;
    chain.pass(CHALLENGE_S + crate::orders::INGRESS_LIFETIME_S);
    steps(&module, &chain, 3).await;
    let second = start(2);
    chain.install(second.core.signing_pubkey(), 2);
    steps(&second, &chain, 4).await;
    assert!(chain.view().await.registration_active);
    assert!(second.status()["order_worker"]["registration_stopped"].is_null());
}

#[tokio::test]
async fn a_call_that_was_not_sent_goes_again_unchanged() {
    let (module, chain) = (start(1), Ledger::new());
    chain.install(module.core.signing_pubkey(), 1);
    chain.fates(&[Fate::NotSent, Fate::Runs(0), Fate::NotSent]);
    let not_sent = || module.status()["order_worker"]["registration_not_sent"].clone();
    // T 22: the status names a fixed label and never the raw error text.
    steps(&module, &chain, 1).await;
    assert_eq!(not_sent(), crate::registration::NOT_SENT_OTHER);
    steps(&module, &chain, 1).await;
    assert!(not_sent().is_null());
    steps(&module, &chain, 4).await;
    assert!(not_sent().is_null());
    assert_eq!(
        chain.methods(),
        ["challenge", "challenge", "verify", "verify"]
    );
    let calls = chain.calls.lock().unwrap();
    assert_eq!(calls[2], calls[3]);
}

#[tokio::test]
async fn a_restart_goes_on_from_the_events() {
    // Before the challenge, with an open one, and with one that has ended.
    for (steps_before, pause, wanted) in [
        (0, 0, vec!["challenge", "verify"]),
        (1, 0, vec!["challenge", "verify"]),
        (1, CHALLENGE_S, vec!["challenge", "challenge", "verify"]),
    ] {
        let (first, chain) = (start(1), Ledger::new());
        chain.install(first.core.signing_pubkey(), 1);
        steps(&first, &chain, steps_before).await;
        chain.pass(pause);
        let second = start(2);
        // Nothing before the operator installs the key of the new start.
        steps(&second, &chain, 2).await;
        assert_eq!(chain.methods().len(), steps_before);
        chain.install(second.core.signing_pubkey(), 2);
        steps(&second, &chain, 4).await;
        assert_eq!(chain.methods(), wanted);
        assert!(chain.view().await.registration_active);
    }
    // A verification of the old key does not register the new one, and a registration that is
    // there is not repeated.
    let (first, chain) = (start(1), Ledger::new());
    chain.install(first.core.signing_pubkey(), 1);
    steps(&first, &chain, 3).await;
    steps(&start(1), &chain, 3).await;
    assert_eq!(chain.methods(), ["challenge", "verify"]);
    let second = start(2);
    chain.install(second.core.signing_pubkey(), 2);
    assert!(!chain.view().await.registration_active);
    steps(&second, &chain, 4).await;
    assert_eq!(
        chain.methods(),
        ["challenge", "verify", "challenge", "verify"]
    );
}

#[tokio::test]
async fn a_small_reserve_does_not_repeat_the_call_and_a_missing_challenge_brings_a_new_one() {
    use Fate::{Refused, Runs};
    // G6: the same amount never covers it.
    for (fates, sent) in [
        (vec![Refused(OUT_OF_FUEL)], vec!["challenge"]),
        (
            vec![Runs(0), Refused(OUT_OF_FUEL)],
            vec!["challenge", "verify"],
        ),
    ] {
        let (module, chain) = (start(1), Ledger::new());
        chain.install(module.core.signing_pubkey(), 1);
        chain.fates(&fates);
        steps(&module, &chain, 6).await;
        assert_eq!(chain.methods(), sent);
    }

    let (module, chain) = (start(1), Ledger::new());
    chain.install(module.core.signing_pubkey(), 1);
    let missing = u64::from(tee_market_api::status::NO_CHALLENGE);
    chain.fates(&[Runs(0), Refused(missing)]);
    steps(&module, &chain, 6).await;
    assert_eq!(
        chain.methods(),
        ["challenge", "verify", "challenge", "verify"]
    );

    // V3, V11: a full contract has room after one lifetime of a challenge.
    let (module, chain) = (start(1), Ledger::new());
    chain.install(module.core.signing_pubkey(), 1);
    chain.fates(&[Refused(u64::from(tee_market_api::status::FULL))]);
    steps(&module, &chain, 3).await;
    assert_eq!(chain.methods(), ["challenge"]);
    chain.pass(CHALLENGE_S);
    steps(&module, &chain, 4).await;
    assert_eq!(chain.methods(), ["challenge", "challenge", "verify"]);
}

#[tokio::test]
async fn a_refusal_is_not_paid_for_again_until_its_cause_changes() {
    use Fate::{Refused, Runs};
    let expired = 1214;
    let (module, chain) = (start(1), Ledger::new());
    chain.install(module.core.signing_pubkey(), 1);
    chain.fates(&[Runs(0), Runs(expired)]);
    steps(&module, &chain, 6).await;
    assert_eq!(
        chain.methods(),
        ["challenge", "verify", "challenge", "verify"]
    );

    // The result of the report, and the refusal of the call itself.
    for fate in [Runs(1206), Runs(1211), Refused(NOT_ACTIVE)] {
        let (module, chain) = (start(1), Ledger::new());
        chain.install(module.core.signing_pubkey(), 1);
        chain.fates(&[Runs(0), fate]);
        steps(&module, &chain, 3).await;
        chain.pass(CHALLENGE_S + 1);
        steps(&module, &chain, 3).await;
        assert_eq!(chain.methods(), ["challenge", "verify"]);
        let (Runs(code) | Refused(code)) = fate else {
            unreachable!()
        };
        assert_eq!(refused(&module), code);
        // A later admission can cure a rejected release, not a wrong binding.
        let nitro = chain_inputs().nitro_verifier;
        chain.push(nitro, "tee.release.admitted", &[]);
        steps(&module, &chain, 4).await;
        let again = fate == Runs(1211);
        assert_eq!(chain.view().await.registration_active, again);
        if !again {
            // A new start begins again.
            let next = start(2);
            chain.install(next.core.signing_pubkey(), 2);
            steps(&next, &chain, 4).await;
            assert!(chain.view().await.registration_active);
        }
        assert_eq!(chain.methods().len(), 4);
    }
}

/// D1: a call that was not sent waits for the next read of the view. It brings none itself, so a module
/// without money or without a node does not read the Block Manager without a pause.
#[tokio::test(start_paused = true)]
async fn a_registration_that_was_not_sent_does_not_hasten_the_next_read() {
    let (module, chain) = (start(1), Arc::new(Ledger::new()));
    chain.install(module.core.signing_pubkey(), 1);
    chain.fates(&[Fate::NotSent; 1_000]);
    let worker = tokio::spawn(module.clone().run_orders(chain.clone(), chain_inputs()));
    // The time stands still while this loop runs.
    for _ in 0..500 {
        tokio::task::yield_now().await;
    }
    assert_eq!(*chain.reads.lock().unwrap(), 1);
    assert_eq!(chain.methods(), ["challenge"]);
    // The next read repeats it, and a call that is on its way brings the read of its effect.
    chain.fates(&[]);
    module.orders_changed.notify_one();
    // The paused clock moves only when no task has work left.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(chain.methods(), ["challenge", "challenge", "verify"]);
    assert!(chain.view().await.registration_active);
    worker.abort();
}
