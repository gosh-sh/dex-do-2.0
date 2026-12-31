//! Local chain boundary for certification tests; the production order processor
//! constructs and signs every answer inspected here.

use super::support::*;
use crate::answer::{self, Answer, AnswerBody, Step};
use crate::orders::{ChainSnapshot, DeployAnswer, DeployOrder, DeployResult, DeploymentChain};
use crate::Deployment;
use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

#[derive(Default)]
struct Chain {
    snapshot: Mutex<ChainSnapshot>,
    sent: Mutex<Vec<DeployAnswer>>,
}

#[async_trait]
impl DeploymentChain for Chain {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        Ok(self.snapshot.lock().unwrap().clone())
    }
    async fn next_event(&self) -> Result<(), String> {
        panic!("the finite fixture must not start an event loop")
    }
    async fn wallet_key(&self, _: &[u8; 64], _: u64) -> Result<Option<[u8; 32]>, String> {
        Ok(Some(ordering_key().verifying_key().to_bytes()))
    }
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        assert_eq!(target, chain_inputs().nitro_verifier);
        self.sent.lock().unwrap().push(answer);
        Ok(None)
    }
}

/// One read of the event view by the module.
pub(super) async fn read_view(module: &Deployment, view: ChainSnapshot) {
    let chain = Chain {
        snapshot: Mutex::new(view),
        ..Default::default()
    };
    module.process_chain(&chain, &chain_inputs()).await.unwrap();
}

/// The wallet whose order delivered the machine of `delivered`.
pub(super) const DELIVERED_TO: [u8; 64] = [0x3a; 64];

/// A view in which an order of the module operator delivered `MACHINE_ID`.
pub(super) fn delivered() -> ChainSnapshot {
    let order = DeployOrder {
        order_contract: order_contract(),
        // Above the numbers of `deploy`.
        order: u64::MAX,
        wallet: DELIVERED_TO,
        provider: "vpsbg".into(),
        release_id: Sha256::digest(IMAGE).into(),
    };
    let result = DeployResult {
        nitro_verifier: chain_inputs().nitro_verifier,
        order: order.order,
        wallet: order.wallet,
        operator: OPERATOR,
        attempt: 1,
        kind: 0,
        step: Step::Certify,
        code: String::new(),
        machine_id_sha256: Sha256::digest(MACHINE_ID).into(),
        image_id_sha256: Sha256::digest("456").into(),
        answer_sha256: [0x4a; 32],
        failed_ids: vec![],
    };
    ChainSnapshot {
        orders: vec![order],
        results: vec![result],
        module_authority: Some(super::support::installed_module()),
        ..Default::default()
    }
}

/// A current event view, which the module's own attestation needs (market D1).
pub(super) async fn follow_view(module: &Deployment) {
    let view = ChainSnapshot {
        challenge_s: Some(300),
        ..Default::default()
    };
    read_view(module, view).await;
}

pub(super) async fn deploy(module: Arc<Deployment>, provider: &str) -> Answer {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let inputs = chain_inputs();
    let chain = Chain {
        snapshot: Mutex::new(ChainSnapshot {
            registration_active: true,
            module_authority: Some(super::support::installed_module()),
            ..Default::default()
        }),
        ..Default::default()
    };
    // Establish uninterrupted operation before queuing a new order, as opposed
    // to a startup order, which intentionally receives a restarted answer.
    module.process_chain(&chain, &inputs).await.unwrap();
    let number = NEXT.fetch_add(1, Ordering::SeqCst);
    chain.snapshot.lock().unwrap().orders.push(DeployOrder {
        order_contract: order_contract(),
        order: number,
        wallet: [0x39; 64],
        provider: provider.into(),
        release_id: Sha256::digest(IMAGE).into(),
    });
    module.process_chain(&chain, &inputs).await.unwrap();
    let sent = std::mem::take(&mut *chain.sent.lock().unwrap());
    assert_eq!(
        sent.len(),
        1,
        "every certification attempt yields one chain answer"
    );
    let envelope = &sent[0];
    assert_eq!(envelope.nitro_verifier, inputs.nitro_verifier);
    let answer = answer::decode(&envelope.answer).unwrap();
    assert_eq!(answer.order, number);
    assert_eq!(answer.wallet, [0x39; 64]);
    assert_eq!(answer.module_pubkey, module.core.signing_pubkey());
    assert_eq!(answer.attempt, 1);
    VerifyingKey::from_bytes(&answer.module_pubkey)
        .unwrap()
        .verify_strict(
            &Sha256::digest(tee_market_api::module_identity::preimage(
                tee_market_api::module_identity::ANSWER,
                &inputs.shared(),
                &inputs.module_id(),
                1,
                &Sha256::digest(&envelope.answer).into(),
            )),
            &Signature::from_bytes(&envelope.answer_sig),
        )
        .unwrap();
    let encoded = serde_json::to_string(&success_or_code(&answer)).unwrap();
    assert!(!encoded.contains(TOKEN));
    assert!(!encoded.contains(SECOND_TOKEN));
    if matches!(answer.body, AnswerBody::Success { .. }) {
        let result = DeployResult::from_answer(envelope, OPERATOR).unwrap();
        chain.snapshot.lock().unwrap().results.push(result);
        module.process_chain(&chain, &inputs).await.unwrap();
    }
    answer
}

fn success_or_code(answer: &Answer) -> Value {
    match &answer.body {
        AnswerBody::Success {
            certificate,
            machine_id,
            address,
            image_id,
        } => json!({
            "deploy_cert": certificate, "machine_id": machine_id,
            "address": opened(&answer.wallet, address).unwrap().ip(), "image_id": image_id,
        }),
        AnswerBody::Failure { code, .. } => json!({"code": code}),
    }
}

pub(super) fn success(answer: Answer) -> Value {
    assert!(
        matches!(answer.body, AnswerBody::Success { .. }),
        "{answer:?}"
    );
    success_or_code(&answer)
}

pub(super) fn failure(answer: Answer, expected: &str) {
    let AnswerBody::Failure {
        code,
        step,
        machine_id,
        image_id,
    } = answer.body
    else {
        panic!("expected {expected}, got success");
    };
    assert_eq!(code, expected);
    if matches!(step, Step::Certify | Step::Stop) {
        assert_eq!(machine_id, MACHINE_ID);
        assert_eq!(image_id, "456");
    }
    if step == Step::Stop {
        assert_eq!(code, "provider_error");
    }
}
