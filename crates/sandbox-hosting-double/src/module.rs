//! The module route on the stand: the seller's `ModuleHosting`, and the deployment module with
//! the VPSBG plugin as its operator starts it. Its doubles are the hosting provider
//! (`vpsbg::Vpsbg`) and the enclave's Nitro document, which a synthetic test root signs.

use crate::{
    operator::{binding_request_to, secret_request},
    synthetic,
    vpsbg::{Vpsbg, DAUGHTER_UKI, PLAN, TOKEN},
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sandbox_records::{canon::Origin, crypto::sha256, Assignment, DaughterManifest, Record};
use serde_json::{json, Value};
use std::{
    process::Stdio,
    sync::{Arc, Mutex},
};
use tee_deploy::{
    daughter_chain::{self, Read},
    local_stand::LocalStandChain,
    orders::{
        ChainInputs, ChainSnapshot, DeployAnswer, DeploymentChain, ModuleCall, PackageIds,
        SendFailure,
    },
    runtime::serve_orders,
    Deployment, DeploymentInputs, PackagedManifest, Release,
};
use tee_seller::module_hosting::ModuleHosting;
use tee_seller::sandbox::Outcome;
use tee_seller::sandbox_run::{Connection, Found, Hosting, Placed, Rental};
use tee_seller::stand::StandEvents;
use tokio::io::AsyncWriteExt;

/// The miner release that a module always packages; nobody orders it here.
const MINER_UKI: &[u8] = b"MZ\0test-only synthetic miner UKI";
/// The provider id of the module's one console.
pub const PROVIDER: &str = "vpsbg";

/// The adapter digest of the module's console plugin (GOSH Sandbox Extensions X14).
pub fn adapter() -> [u8; 32] {
    use tee_miner_provider_api::ConsolePlugin;
    sha256(tee_deploy_vpsbg::Vpsbg.adapter())
}

/// The stand's contracts and the module that the stand registered.
#[derive(Clone)]
pub struct Stand {
    pub endpoint: String,
    /// The module operator.
    pub gosh: [u8; 64],
    pub package_ids: PackageIds,
    pub nitro_verifier: [u8; 64],
    pub code_store: [u8; 64],
    pub module_release: [u8; 32],
    /// The seed of the module's signing key, the stand's identity `user`, and its wallet.
    pub seed: [u8; 32],
    pub wallet: [u8; 64],
    /// The stand takes one call at a time.
    pub calls: Arc<tokio::sync::Mutex<()>>,
}

/// The module's chain view on the stand: `LocalStandChain` and, as on a network, the facts
/// of its daughter orders.
struct Chain {
    stand: LocalStandChain,
    calls: Arc<tokio::sync::Mutex<()>>,
    events: StandEvents,
    inputs: ChainInputs,
    order_contract: [u8; 64],
    daughters: Vec<PackagedManifest>,
}

#[async_trait]
impl DeploymentChain for Chain {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        let mut snapshot = self.stand.snapshot().await?;
        let (store, order_contract) = (&self.inputs.code_store, &self.order_contract);
        let mut k3 = Vec::new();
        for name in [
            daughter_chain::RELEASE_ADMITTED,
            daughter_chain::RELEASE_RETIRING,
        ] {
            k3.extend(
                self.events
                    .account_events(Some(store), Some(name), None)
                    .await?
                    .0,
            );
        }
        let orders = self
            .events
            .account_events(Some(order_contract), None, None)
            .await?
            .0;
        let nitro = Some(&self.inputs.nitro_verifier);
        let name = Some(daughter_chain::DEPLOY_RESULT);
        let nitro = self.events.account_events(nitro, name, None).await?.0;
        let mut leases = std::collections::BTreeMap::new();
        for lease in daughter_chain::leases(order_contract, &orders) {
            let mut events = self
                .events
                .account_events(Some(&lease), None, None)
                .await?
                .0;
            // As on a network, the payer's Wallet proves the principal of the order.
            if let Some(payer) = events.iter().find_map(tee_seller::sandbox::funding_payer) {
                let proofs = self.events.account_events(Some(&payer), None, None);
                events.extend(proofs.await?.0);
            }
            leases.insert(lease, events);
        }
        let read = Read {
            code_store: store,
            order_contract,
            vector: self.inputs.package_ids.as_ref(),
            k3: &k3,
            orders: &orders,
            nitro: &nitro,
            leases: &leases,
            // The stand's contracts refuse no notification.
            refused: &[],
        };
        snapshot.daughters = daughter_chain::facts(&read, &self.daughters, snapshot.block_time);
        let now = snapshot.block_time;
        daughter_chain::withhold_unfunded(&mut snapshot.daughters, now, |order| async move {
            self.events.funds(&order).await.ok().flatten()
        })
        .await;
        Ok(snapshot)
    }
    async fn next_event(&self) -> Result<(), String> {
        self.stand.next_event().await
    }
    async fn wallet_key(&self, wallet: &[u8; 64], order: u64) -> Result<Option<[u8; 32]>, String> {
        self.stand.wallet_key(wallet, order).await
    }
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, SendFailure> {
        let _call = self.calls.lock().await;
        self.stand.send(target, answer).await
    }
    async fn register(&self, call: &ModuleCall) -> Result<Option<u64>, SendFailure> {
        let _call = self.calls.lock().await;
        self.stand.register(call).await
    }
}

/// A run of the synthetic Nitro root's signer.
async fn nitro(mode: &str, input: &Value) -> Result<Value, String> {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/tee-verifier/tests/fixtures/nitro_fixture.py"
    );
    let mut signer = tokio::process::Command::new("python3")
        .args(["-B", script, mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "cannot run the Nitro signer")?;
    let mut stdin = signer.stdin.take().ok_or("no signer input")?;
    // `--policy` reads no input and can end first.
    let _ = stdin.write_all(input.to_string().as_bytes()).await;
    drop(stdin);
    let output = signer
        .wait_with_output()
        .await
        .map_err(|_| "the Nitro signer failed")?;
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid Nitro signer answer".to_owned())
}

struct SyntheticNitro;

#[async_trait]
impl tee_miner::Attestor for SyntheticNitro {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        Err("an enclave binds its values separately".into())
    }
    async fn attest_manifest(
        &self,
        nonce: [u8; 32],
        manifest_hash: [u8; 32],
        kem: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let now = now.map_err(|_| "the clock is before 1970")?.as_secs();
        let values = json!({"nonce":hex::encode(nonce),"user_data":hex::encode(manifest_hash),
            "public_key":hex::encode(kem),"block_time":now});
        let document = nitro("--document", &values).await?;
        hex::decode(document.as_str().unwrap_or_default()).map_err(|_| "invalid document".into())
    }
}

/// Starts the module, which packages the daughter release of `manifest`, gives it its operator
/// and the console credential (T §22.5), and reads the console's tenant from its status.
pub async fn start(stand: &Stand, manifest: &[u8], vpsbg: &Arc<Vpsbg>) -> Result<[u8; 32], String> {
    let packaged = || -> Result<PackagedManifest, String> {
        Ok(PackagedManifest {
            manifest: DaughterManifest::from_canonical(manifest)
                .map_err(|_| "invalid daughter manifest")?,
            manifest_sha256: sha256(manifest),
            artifact: DAUGHTER_UKI.to_vec(),
        })
    };
    let miner = sha256(MINER_UKI);
    let mut policy = synthetic::vcek_trust();
    let measurements: Value = serde_json::from_slice(&synthetic::measurements(miner))
        .map_err(|_| "invalid measurements")?;
    policy.snp.uki =
        serde_json::from_value(measurements["uki"].clone()).map_err(|_| "invalid measurements")?;
    let inputs = DeploymentInputs {
        profiles_json: json!({"v":1,"profiles":{PROVIDER:{"plugin":"vpsbg",
            "origins":{"api":"https://api.vpsbg.eu"},
            "params":{"plan":{"name":"test","plan":PLAN,"billing_cycle":"1","image_id":1}}}}})
        .to_string()
        .into_bytes(),
        releases: vec![Release {
            release_id: miner,
            image: MINER_UKI.to_vec(),
        }],
        daughters: vec![packaged()?.release()],
        policy,
        collateral: vec![serde_json::from_slice(&synthetic::vcek_collateral())
            .map_err(|_| "invalid synthetic collateral")?],
        module_release_id: stand.module_release,
        verifier_executables: Vec::new(),
    };
    let module = Deployment::on_stand(
        inputs,
        vec![Box::new(tee_deploy_vpsbg::Vpsbg)],
        Arc::new(SyntheticNitro),
        vpsbg.clone(),
        vpsbg.client()?,
        &stand.seed,
    )?;

    let client = || {
        reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(|_| "cannot build the operator's client")
    };
    let chain_inputs = ChainInputs {
        nitro_verifier: stand.nitro_verifier,
        code_store: stand.code_store,
        package_ids: stand.package_ids,
    };
    let [network, operator] = [&stand.gosh[..32], &stand.gosh[32..]]
        .map(|half| <[u8; 32]>::try_from(half).expect("32 bytes"));
    let endpoint = stand.endpoint.clone();
    let chain = Chain {
        stand: LocalStandChain::remote(client()?, endpoint.clone(), chain_inputs.clone())
            .with_wallet(stand.wallet, "user"),
        calls: stand.calls.clone(),
        events: StandEvents::new(endpoint)?,
        order_contract: chain_inputs.order_contract(&operator),
        inputs: chain_inputs.clone(),
        daughters: vec![packaged()?],
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| "cannot bind the module")?;
    let address = listener.local_addr().map_err(|_| "no local address")?;
    tokio::spawn(async move {
        let forever = std::future::pending();
        let ended = serve_orders(module, listener, Arc::new(chain), chain_inputs, forever).await;
        println!("the deployment module ended: {ended:?}");
    });

    let client = client()?;
    let answered = async |request: reqwest::RequestBuilder| -> Result<Value, String> {
        let response = request.send().await.map_err(|e| e.to_string())?;
        let status = response.status();
        let body = response.text().await.map_err(|e| e.to_string())?;
        if status != 200 {
            return Err(format!("the module answers {status}: {body}"));
        }
        serde_json::from_str(&body).map_err(|e| e.to_string())
    };
    let api = format!("https://{address}/v1");
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let status = answered(client.get(format!("{api}/status"))).await?;
    let binding = binding_request_to(&owner, &status, network, [network, operator]);
    answered(client.put(format!("{api}/operator")).json(&binding)).await?;
    let credential = TOKEN.as_bytes();
    let secret = secret_request(
        &owner,
        &status,
        "provider_credential",
        PROVIDER,
        1,
        credential,
    );
    answered(client.post(format!("{api}/secrets")).json(&secret)).await?;

    let status = answered(client.get(format!("{api}/status"))).await?;
    let tenant = &status["providers"][PROVIDER]["tenant_sha256"];
    let tenant = hex::decode(tenant.as_str().unwrap_or_default()).ok();
    let tenant = tenant.and_then(|tenant| tenant.try_into().ok());
    tenant.ok_or("the module names no tenant".into())
}

/// The seller's module route, whose daughters answer at the double's machines: only the address
/// of a connection differs from `ModuleHosting`.
pub struct ModuleRoute {
    pub hosting: ModuleHosting,
    pub seller: SigningKey,
    pub vpsbg: Arc<Vpsbg>,
    /// Every body that the seller program and its daughters sent each other.
    pub exchanged: Exchanged,
}

pub type Exchanged = Arc<Mutex<Vec<Vec<u8>>>>;

/// A connection of the seller program to its daughter, whose bodies are kept.
struct Kept(Box<dyn Connection>, Exchanged);

impl Kept {
    fn keep(&self, body: &[u8]) {
        let mut kept = self.1.lock().unwrap_or_else(|e| e.into_inner());
        kept.push(body.to_vec());
    }
}

#[async_trait]
impl Connection for Kept {
    fn spki_sha256(&self) -> [u8; 32] {
        self.0.spki_sha256()
    }
    fn is_open(&self) -> bool {
        self.0.is_open()
    }
    async fn post(&mut self, path: &str, body: Vec<u8>) -> Option<Vec<u8>> {
        self.keep(&body);
        let answer = self.0.post(path, body).await?;
        self.keep(&answer);
        Some(answer)
    }
}

#[async_trait]
impl Hosting for ModuleRoute {
    async fn find(&self, rental: &Rental) -> Result<Found, String> {
        self.hosting.find(rental).await
    }
    async fn provision(&self, rental: &Rental) -> Outcome {
        self.hosting.provision(rental).await
    }
    async fn co_sign(&self, placed: &Placed, assignment: &Assignment) -> Option<[u8; 64]> {
        self.hosting.co_sign(placed, assignment).await
    }
    async fn clean(&self, rental: &Rental, placed: Option<&Placed>) -> Result<bool, String> {
        self.hosting.clean(rental, placed).await
    }
    async fn connect(&self, _rental: &Rental, endpoint: &Origin) -> Option<Box<dyn Connection>> {
        let connection = Box::new(self.vpsbg.open(endpoint, &self.seller).await?);
        Some(Box::new(Kept(connection, self.exchanged.clone())))
    }
}
