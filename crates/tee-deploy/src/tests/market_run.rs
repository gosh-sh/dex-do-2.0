//! The module program on the stand of tests/e2e/market_run.py (scenarios 4.2 and 4.10): its operator binds it and
//! registers the wallet of its key with the evidence of its API, the seller pays for a machine, and the module
//! delivers it and answers through that wallet; a restarted program goes on with the order that the restart
//! interrupted. The Nitro document, the hosting provider's console and the machine's miner are synthetic.

use super::*;
use crate::local_stand::send_args;
use crate::orders::{order_label, PackageIds, MODULE_RELEASE_ADDED};
use tokio::task::JoinHandle;

/// A document of the synthetic Nitro root for the module's own manifest, at this chain time.
struct SyntheticNitro(u64);
#[async_trait]
impl Attestor for SyntheticNitro {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        Err("an enclave binds its values separately".into())
    }
    async fn attest_manifest(
        &self,
        nonce: [u8; 32],
        manifest_hash: [u8; 32],
        kem: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/tee-verifier/tests/fixtures/nitro_fixture.py"
        );
        let command = json!({"nitro_fixture":["python3","-B",script,"--document"]});
        let values = json!({"nonce":hex::encode(nonce),"user_data":hex::encode(manifest_hash),
            "public_key":hex::encode(kem),"block_time":self.0});
        let document = verifier_flow::fixture(&command, &values);
        Ok(hex::decode(document.as_str().unwrap()).unwrap())
    }
}

async fn answered(request: reqwest::RequestBuilder) -> Value {
    let response = request.send().await.unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// What `find` gives once it gives something.
async fn until<T>(what: &str, mut find: impl AsyncFnMut() -> Option<T>) -> T {
    let found = async {
        loop {
            if let Some(found) = find().await {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    let found = tokio::time::timeout(Duration::from_secs(240), found).await;
    found.unwrap_or_else(|_| panic!("{what}"))
}

/// The stand behind a program, with the answers that the program sent and whether its wallet took each.
struct Answers(LocalStandChain, Mutex<Vec<(DeployAnswer, bool)>>);
#[async_trait]
impl DeploymentChain for Answers {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        self.0.snapshot().await
    }
    async fn next_event(&self) -> Result<(), String> {
        self.0.next_event().await
    }
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        let sent = self.0.send(target, answer.clone()).await;
        self.1.lock().unwrap().push((answer, sent.is_ok()));
        sent
    }
}

/// A module program that its operator has bound, with its API.
struct Program {
    module: Arc<Deployment>,
    chain: Arc<Answers>,
    base: String,
    bound: Value,
    task: JoinHandle<Result<(), String>>,
}

struct Run {
    record: Value,
    client: reqwest::Client,
}

impl Run {
    fn new() -> Self {
        let path = std::env::var("MARKET_RUN").expect("MARKET_RUN");
        let client = reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        Self {
            record: serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap(),
            client,
        }
    }
    fn text(&self, name: &str) -> &str {
        self.record[name].as_str().unwrap()
    }
    fn shared(&self, name: &str) -> [u8; 64] {
        chain_address(self.record["shared"][name].as_str().unwrap())
    }
    fn wallet(&self, role: &str) -> [u8; 64] {
        chain_address(self.record["wallets"][role].as_str().unwrap())
    }

    /// The program whose key is the one of the stand's `identity`, which signs the calls of the module's wallet.
    async fn start(&self, identity: &'static str, seed: u8, console: Arc<Mutex<State>>) -> Program {
        let time = self.record["time"].as_u64().unwrap();
        let attestor = Arc::new(SyntheticNitro(time));
        let release = hex::decode(self.text("module_release")).unwrap();
        let release = release.try_into().unwrap();
        let mut module = verifier_flow::unbound_for_release(console, release, attestor, time);
        let core = &mut Arc::get_mut(&mut module).unwrap().core;
        core.set_test_signing_key(&[seed; 32]);
        assert_eq!(
            hex::encode(core.signing_pubkey()),
            self.record["keys"][identity].as_str().unwrap()
        );
        let inputs = ChainInputs {
            nitro_verifier: self.shared("tee_verifier_nitro"),
            code_store: self.shared("code_store"),
            package_ids: PackageIds::WithCatalog(
                hex::decode(self.text("ids")).unwrap().try_into().unwrap(),
            ),
        };
        let endpoint = self.text("endpoint").to_owned();
        let chain = LocalStandChain::remote(self.client.clone(), endpoint, inputs.clone())
            .with_wallet(self.wallet(identity), identity);
        let chain = Arc::new(Answers(chain, Mutex::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(crate::runtime::serve_orders(
            module.clone(),
            listener,
            chain.clone(),
            inputs,
            std::future::pending(),
        ));

        // T §22.5: the module operator, GOSH, binds the module and gives it the console's credential.
        let api = format!("{base}/v1");
        let status = answered(self.client.get(format!("{api}/status"))).await;
        let owner_contract = chain_owner(self.text("gosh"));
        let [network, _] = owner_contract;
        let binding = binding_request_to(&owner(), &status, network, owner_contract);
        let bound = answered(self.client.put(format!("{api}/operator")).json(&binding)).await;
        let credential = TOKEN.as_bytes();
        let secret = secret_request(
            &owner(),
            &status,
            "provider_credential",
            "dummy",
            1,
            credential,
        );
        answered(self.client.post(format!("{api}/secrets")).json(&secret)).await;
        Program {
            module,
            chain,
            base,
            bound,
            task,
        }
    }

    /// D1, V5, V8, W3: the operator's `verify` with the module's evidence registers its wallet.
    async fn register(&self, program: &Program) {
        let attest = self.client.post(format!("{}/v1/attest", program.base));
        let attest = attest.json(&json!({"nonce":self.text("nonce")}));
        until("a ready module", async || {
            let answer = attest.try_clone().unwrap().send().await.unwrap();
            (answer.status() != 503).then_some(())
        })
        .await;
        let verify = json!({"evidence":answered(attest).await,
            "collateral":{"kind":"nitro","data":{}},"binding":program.bound["owner_binding"]});
        let active = async || program.chain.snapshot().await.unwrap().registration_active;
        assert!(!active().await);
        let verifier = self.record["shared"]["tee_verifier_nitro"].as_str();
        self.relay(
            program,
            verifier.unwrap(),
            "tee.verify",
            &verify.to_string().into_bytes(),
        )
        .await;
        assert!(active().await);
    }

    /// A call of the GOSH multisig; its double adds the length of the ABI `bytes` value.
    async fn relay(&self, program: &Program, to: &str, method: &str, body: &[u8]) {
        // The relay attaches the method's fixed tariff, if any.
        let tariff = tee_seller::tariff(tee_seller::method_id(method));
        let mut call = json!({"destination":to,"method":method,"body":hex::encode(body)});
        if tariff > 0 {
            call["shells"] = json!(tariff.to_string());
        }
        let gosh = chain_address(self.text("gosh"));
        let call = |_| call.to_string().into_bytes();
        let relayed = program.chain.0.submit("user", &gosh, "stand.relay", call);
        relayed.await.unwrap();
    }

    /// W1: the owner of the wallet of `role` sends one message through it; `value` takes the SHELL of its FUEL.
    async fn send(
        &self,
        program: &Program,
        role: &str,
        to: &[u8; 64],
        method: &str,
        body: &str,
        value: impl FnOnce(u64) -> u128,
    ) {
        let body = [&(body.len() as u32).to_le_bytes()[..], body.as_bytes()].concat();
        let args = |fuel| send_args(to, method, value(fuel), fuel, &body);
        let wallet = self.wallet(role);
        let sent = program.chain.0.submit(role, &wallet, "wallet.send", args);
        sent.await.unwrap();
    }

    /// R2, W1: the seller of the wallet of `role` pays for a machine.
    async fn order(&self, program: &Program, role: &str) {
        let release = hex::encode(Sha256::digest(IMAGE));
        let body = json!({"provider":1,"release_id":release}).to_string();
        let value = u128::from(self.record["price"].as_u64().unwrap()) + 100_000;
        let order = self.shared("miner_order");
        self.send(program, role, &order, "miner.order.order", &body, |_| value)
            .await;
    }

    /// V10: the `deploy.result` events once there are `count` of them.
    async fn results(&self, program: &Program, count: usize) -> Vec<DeployResult> {
        let results = until("a deploy.result", async || {
            let results = program.chain.snapshot().await.unwrap().results;
            (results.len() >= count).then_some(results)
        })
        .await;
        assert_eq!(results.len(), count);
        results
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "tests/e2e/market_run.py runs it over a local stand"]
async fn the_module_registers_its_wallet_and_answers_a_paid_order_through_it() {
    let run = Run::new();
    let console = state(vec![Attempt::Success, Attempt::Success]);
    let program = run.start("user", 0x33, console).await;
    run.register(&program).await;
    // D1, D2, V12: the module delivers the machine that each seller pays for: the seller's and
    // the second seller's of the market run, the wallet of `user`.
    let sellers = ["developer", "user"];
    for seller in sellers {
        run.order(&program, seller).await;
    }
    let results = run.results(&program, 2).await;
    for seller in sellers {
        let delivered =
            |result: &DeployResult| (result.kind, result.wallet) == (0, run.wallet(seller));
        assert!(results.iter().any(delivered), "{seller}");
    }
    program.task.abort();
}

#[tokio::test]
#[ignore = "tests/e2e/market_run.py runs it over a local stand"]
async fn a_restarted_module_keeps_the_interrupted_order_pending() {
    let run = Run::new();
    // The registered program ends while the console works on its attempt, which leaves a machine and an image.
    let console = state(vec![Attempt::Success, Attempt::Success]);
    console.lock().unwrap().deployment_delay = Some(RETRY);
    let program = run.start("user", 0x33, console.clone()).await;
    // The first test's machines and the daughters of the trade step.
    let answered = program.chain.snapshot().await.unwrap().results.len();
    run.order(&program, "developer").await;
    let orders = program.chain.snapshot().await.unwrap().orders;
    let number = orders.iter().map(|order| order.order).max().unwrap();
    until("an attempt", async || {
        let state = console.lock().unwrap();
        state
            .calls
            .iter()
            .any(|call| call == "deploy")
            .then_some(())
    })
    .await;
    program.task.abort();
    let left = ConsoleResources {
        machine_ids: vec!["123".into()],
        image_ids: vec!["455".into()],
    };
    let label = order_label(&run.shared("miner_order"), number);
    console.lock().unwrap().labelled.insert(label, left);
    let deploys = || {
        let state = console.lock().unwrap();
        state.calls.iter().filter(|call| *call == "deploy").count()
    };
    let before = deploys();

    // D2: the restarted program has a new key, whose wallet its operator registers.
    let program = run.start("package-owner", 0x32, console.clone()).await;
    let seller = run.wallet("developer");
    run.send(&program, "package-owner", &seller, "receive", "{}", |_| 0)
        .await;
    run.register(&program).await;
    // D3: the stand establishes neither an upper bound on the old ingress nor complete old-wallet
    // coverage, so the interrupted paid order stays pending: no `restarted`, no new attempt and
    // no funded send, across further reads.
    let sent = || program.chain.1.lock().unwrap().clone();
    for _ in 0..2 {
        let _idle = program.module.orders.lock().await;
        tokio::time::pause();
        tokio::time::advance(RETRY).await;
        tokio::time::resume();
    }
    run.send(&program, "package-owner", &seller, "receive", "{}", |_| 0)
        .await;
    assert!(sent().is_empty());
    assert_eq!(deploys(), before);
    run.results(&program, answered).await;
    // D1: a jump above can cut short the program's wait for the chain, which it repeats after
    // `DEPLOY_RETRY`; the clock passes that pause too.
    if !program.module.status()["order_worker"]["wait_error"].is_null() {
        let _idle = program.module.orders.lock().await;
        tokio::time::pause();
        tokio::time::advance(RETRY).await;
        tokio::time::resume();
    }

    // D1, K3: another admitted module release ends the program.
    let added = hex::decode(run.text("next_release")).unwrap();
    let store = run.record["shared"]["code_store"].as_str().unwrap();
    run.relay(&program, store, "code_store.add", &added).await;
    let ended = tokio::time::timeout(Duration::from_secs(60), program.task).await;
    assert_eq!(ended.unwrap().unwrap().unwrap_err(), MODULE_RELEASE_ADDED);
}
