//! Before its first event view, a normal build's module does not attest
//! (market D1).
#![cfg(not(feature = "test-certificates"))]

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use tee_deploy::{Deployment, DeploymentInputs, MinerAttestation, MinerTransport, Release};
use tee_miner::Attestor;
use tee_miner_provider_api::Origins;

struct NotReached;

#[async_trait]
impl Attestor for NotReached {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        unreachable!("the module asked for a document")
    }
}

#[async_trait]
impl MinerTransport for NotReached {
    async fn attest(&self, _: SocketAddr, _: [u8; 32]) -> Result<MinerAttestation, String> {
        unreachable!("the module called a miner")
    }
    async fn daughter_boot(
        &self,
        _: SocketAddr,
        _: [u8; 32],
        _: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        unreachable!("the module called a daughter")
    }
}

/// The module's API on a loopback port, and a client for it.
async fn serve() -> (String, reqwest::Client) {
    let image = b"synthetic miner release".to_vec();
    let release_id: [u8; 32] = Sha256::digest(&image).into();
    let mut policy: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/policy-uki2-approved.json"
    ))
    .unwrap();
    policy["snp"]["uki"][0]["release_id"] = json!(hex::encode(release_id));
    let profiles = json!({"v":1,"profiles":{"vpsbg":{"plugin":"vpsbg",
        "origins":{"api":"https://api.vpsbg.eu"},
        "params":{"plan":{"name":"test-miner","plan":"vps-test","billing_cycle":"1","image_id":1}}}}});
    let module = Deployment::new(
        DeploymentInputs {
            profiles_json: serde_json::to_vec(&profiles).unwrap(),
            releases: vec![Release { release_id, image }],
            daughters: vec![],
            policy: serde_json::from_value(policy).unwrap(),
            collateral: vec![],
            module_release_id: [0x71; 32],
            verifier_executables: vec![],
        },
        vec![Box::new(tee_deploy_vpsbg::Vpsbg)],
        std::sync::Arc::new(NotReached),
        std::sync::Arc::new(NotReached),
        Origins::new,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(module.serve(listener));
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true);
    (base, client.build().unwrap())
}

#[tokio::test]
async fn a_normal_build_does_not_attest() {
    let (base, client) = serve().await;
    let response = client
        .post(format!("{base}/v1/attest"))
        .json(&json!({"nonce":"23".repeat(32)}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["code"], "not_ready");
}
