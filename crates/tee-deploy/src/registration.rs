//! V8, D1: the module registers the key of its start itself. Its canonical Wallet, which holds that
//! key, sends `tee.challenge` and `tee.verify`. What was done and what comes next follows from the
//! events, so nothing of it is kept over a restart.

use crate::{
    orders::{ChainInputs, ChainSnapshot, DeploymentChain, ModuleCall, SendFailure, OUT_OF_FUEL},
    Deployment,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tee_market_api::status;

/// `1200 +` `policy_rejected` to `provider_rejected`: a later policy or release can admit it.
pub(crate) const POLICY_REJECTED: std::ops::RangeInclusive<u64> = 1209..=1212;
/// `1200 +` `expired_evidence`.
const EXPIRED_EVIDENCE: u64 = 1214;

/// T 22: the reasons that `GET /v1/status` names as they are. Any other one is `NOT_SENT_OTHER`, so no
/// raw error text gets there.
const NOT_SENT: [&str; 13] = [
    "module wallet needs funding",
    "module Wallet operational key or registration changed",
    "no connection to a node",
    tee_seller::network::WALLET_REFUSED,
    "INVALID_MESSAGE",
    "MESSAGE_EXPIRED",
    "MESSAGE_REJECTED",
    "BM_TOKEN_REQUIRED",
    "INVALID_BM_TOKEN",
    "WRONG_PRODUCER",
    "THREAD_MISMATCH",
    "NOT_BLOCK_PRODUCER",
    "QUEUE_OVERFLOW",
];
pub(crate) const NOT_SENT_OTHER: &str = "registration_not_sent";

/// The Wallet's newest one-time number (V3) that no `verify` has consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: [u8; 32],
    pub expires_at: u64,
}

/// What a call of this run waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// A challenge other than the one that was there before.
    Challenge(Option<[u8; 32]>),
    /// The result for this challenge.
    Verify([u8; 32]),
}

/// The one call that is on its way. It goes again only after a proof that it did not run.
struct Sent {
    call: ModuleCall,
    step: Step,
    generation: u64,
    /// The W1 ingress nonce, which alone matches its refusal (G11).
    nonce: Option<u64>,
    again: bool,
    /// The chain time before which it does not go again.
    after: u64,
    /// W1: the Wallet itself refused it. Until the Wallet's state changes, another report would only
    /// pay again.
    stopped: bool,
}

#[derive(Default)]
pub(crate) struct Registering {
    sent: Option<Sent>,
    /// The challenge that the verifier contract did not find.
    spent: Option<[u8; 32]>,
}

impl Registering {
    pub(crate) fn waiting_for_effect(&self) -> bool {
        self.sent.as_ref().is_some_and(|sent| !sent.again)
    }
}

impl Deployment {
    /// Keeps the key of this start registered. The order worker brings each new view.
    pub(crate) async fn keep_registered(
        &self,
        chain: &dyn DeploymentChain,
        inputs: &ChainInputs,
    ) -> std::convert::Infallible {
        loop {
            self.registration_due.notified().await;
            if self.register(chain, inputs).await {
                // The worker reads the effect of the call.
                self.orders_changed.notify_one();
            }
        }
    }

    /// One step of the registration; whether a call is on its way. One that was not sent goes again on
    /// the next read of the view, which it does not hasten.
    pub(crate) async fn register(&self, chain: &dyn DeploymentChain, inputs: &ChainInputs) -> bool {
        let mut state = self.registering.lock().await;
        let Some(view) = self.fresh_view() else {
            return false;
        };
        let key = self.core.signing_pubkey();
        let binding = self.core.identity_status()["owner_binding"].clone();
        let owner = self.core.owner_account();
        let proof = view.module_authority.filter(|proof| {
            proof.operational_key == key && owner == Some(proof.owner.0[32..].try_into().unwrap())
        });
        let Some(proof) = proof.filter(|_| !view.registration_active) else {
            state.sent = None;
            self.registration_refused(None);
            self.registration_stopped(false);
            self.registration_not_sent(None);
            return false;
        };
        let live = view
            .challenge
            .filter(|challenge| challenge.expires_at > view.block_time)
            .filter(|challenge| state.spent != Some(challenge.nonce));

        if let Some(mut sent) = state.sent.take() {
            let done = sent.generation != proof.generation
                || match sent.step {
                    Step::Challenge(before) => view
                        .challenge
                        .is_some_and(|challenge| Some(challenge.nonce) != before),
                    Step::Verify(nonce) => view.verified.is_some_and(|(of, _)| of == nonce),
                };
            if done {
                sent.stopped = false;
            } else if sent.stopped {
                sent.stopped = chain.wallet_refused(&sent.call).await != Ok(false);
            } else {
                self.outcome(chain, &view, &mut sent, &mut state.spent)
                    .await;
            }
            self.registration_stopped(sent.stopped);
            if sent.stopped {
                state.sent = Some(sent);
                return false;
            }
            if !done {
                let useful = match sent.step {
                    Step::Challenge(_) => true,
                    Step::Verify(nonce) => {
                        state.spent != Some(nonce) && live.is_some_and(|live| live.nonce == nonce)
                    }
                };
                if !sent.again || view.block_time < sent.after {
                    state.sent = Some(sent);
                    return false;
                }
                if useful {
                    self.submit_registration(chain, &mut sent).await;
                    state.sent = Some(sent);
                    return state.waiting_for_effect();
                }
            }
        }

        if let Some((_, code)) = view.verified {
            // A passed report is on its way to the Wallet (V6). P19: a missing challenge or an
            // expired report needs a new challenge; any other refusal waits for its cause.
            if ![u64::from(status::NO_CHALLENGE), EXPIRED_EVIDENCE].contains(&code) {
                self.registration_refused(Some(code).filter(|code| *code != 0));
                return false;
            }
        }
        self.registration_refused(None);
        let live = live.filter(|live| state.spent != Some(live.nonce));
        let (call, step) = match live {
            None => (
                ModuleCall::new("tee.challenge", b"{}"),
                Step::Challenge(view.challenge.map(|challenge| challenge.nonce)),
            ),
            Some(Challenge { nonce, .. }) => {
                let Ok(evidence) = self.core.attest(nonce).await else {
                    return false;
                };
                // D1: the view can fall behind while the report is made.
                if self.fresh_view().is_none() {
                    return false;
                }
                let Some(proof) =
                    self.module_wallet_proof(inputs, proof.generation, nonce, &binding)
                else {
                    return false;
                };
                let mut verify = json!({"evidence":evidence,"binding":binding,
                    "collateral":{"kind":"nitro","data":{}},"module_wallet":proof});
                verify.sort_all_objects();
                (
                    ModuleCall::new("tee.verify", verify.to_string().as_bytes()),
                    Step::Verify(nonce),
                )
            }
        };
        let mut sent = Sent {
            call,
            step,
            generation: proof.generation,
            nonce: None,
            again: false,
            after: 0,
            stopped: false,
        };
        self.submit_registration(chain, &mut sent).await;
        state.sent = Some(sent);
        state.waiting_for_effect()
    }

    async fn submit_registration(&self, chain: &dyn DeploymentChain, sent: &mut Sent) {
        let _submission = self.submission.lock().await;
        let result = chain.register(&sent.call).await;
        sent.again = matches!(result, Err(SendFailure::NotExecuted(_)));
        sent.nonce = crate::orders::ingress_nonce(&result);
        self.registration_not_sent(match &result {
            Err(SendFailure::NotExecuted(reason)) => Some(reason),
            _ => None,
        });
    }

    /// D3: a refusal or the chain's own proof that the call never ran; silence decides nothing.
    async fn outcome(
        &self,
        chain: &dyn DeploymentChain,
        view: &ChainSnapshot,
        sent: &mut Sent,
        spent: &mut Option<[u8; 32]>,
    ) {
        let Some(nonce) = sent.nonce else {
            return;
        };
        let refusal = view.answer_refusals.iter().find(|(of, _)| *of == nonce);
        if let Some((_, code)) = refusal {
            sent.nonce = None;
            match (sent.step, *code) {
                (Step::Verify(challenge), code) if code == u64::from(status::NO_CHALLENGE) => {
                    *spent = Some(challenge);
                    sent.again = true;
                }
                // V3, V11: every challenge that the full contract holds has ended by then.
                (Step::Challenge(_), code) if code == u64::from(status::FULL) => {
                    sent.after = view.block_time + u64::from(view.challenge_s.unwrap_or(0));
                    sent.again = true;
                }
                // P19: it needs a correction; a new key begins again.
                (_, code) => {
                    if code == OUT_OF_FUEL {
                        eprintln!(
                            "tee-deploy: release error: {} ran out of its receiver reserve of {} SHELL base units",
                            sent.call.method,
                            sent.call.fuel()
                        );
                    }
                    self.registration_refused(Some(code));
                }
            }
        } else if view.block_time > tee_seller::expire_at(nonce)
            && chain.never_ran(nonce).await == Ok(true)
        {
            // Without the Wallet's state nothing is decided, and the read is repeated.
            if let Ok(refused) = chain.wallet_refused(&sent.call).await {
                sent.nonce = None;
                sent.again = true;
                sent.stopped = refused;
            }
        }
    }

    /// V8: the current key's proof for exactly this challenge and owner binding.
    fn module_wallet_proof(
        &self,
        inputs: &ChainInputs,
        generation: u64,
        nonce: [u8; 32],
        binding: &serde_json::Value,
    ) -> Option<serde_json::Value> {
        let binding = hex::decode(binding["binding_hash"].as_str()?).ok()?;
        let signature = self.module_signature(
            inputs,
            tee_market_api::module_identity::REGISTRATION,
            generation,
            &Sha256::digest([&nonce[..], &binding].concat()).into(),
        );
        Some(
            json!({"wallet_id":hex::encode(inputs.module_id()),"generation":generation,
            "signature":hex::encode(signature)}),
        )
    }

    fn fresh_view(&self) -> Option<Arc<ChainSnapshot>> {
        let view = self.event_view.lock().unwrap_or_else(|e| e.into_inner());
        view.is_fresh().then(|| view.accepted())?
    }

    fn registration_stopped(&self, stopped: bool) {
        let mut worker = self.order_worker.lock().unwrap_or_else(|e| e.into_inner());
        let reason = stopped.then_some("the module's wallet itself refused the call");
        if worker.registration_stopped != reason {
            if let Some(reason) = reason {
                eprintln!("tee-deploy: the module's registration stands: {reason}");
            }
            worker.registration_stopped = reason;
        }
    }

    fn registration_not_sent(&self, reason: Option<&str>) {
        let mut worker = self.order_worker.lock().unwrap_or_else(|e| e.into_inner());
        let label = |reason| NOT_SENT.into_iter().find(|known| *known == reason);
        let reason = reason.map(|reason| label(reason).unwrap_or(NOT_SENT_OTHER));
        if worker.registration_not_sent != reason {
            if let Some(reason) = reason {
                eprintln!("tee-deploy: the module's registration was not sent: {reason}");
            }
            worker.registration_not_sent = reason;
        }
    }

    fn registration_refused(&self, code: Option<u64>) {
        let mut worker = self.order_worker.lock().unwrap_or_else(|e| e.into_inner());
        if worker.registration_refused != code {
            if let Some(code) = code {
                eprintln!("tee-deploy: the module's registration was refused with status {code}");
            }
            worker.registration_refused = code;
        }
    }
}
