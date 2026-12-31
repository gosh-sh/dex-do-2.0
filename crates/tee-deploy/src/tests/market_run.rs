//! The module program on the stand of tests/e2e/market_run.py (scenarios 4.2 and 4.10): its operator binds it and
//! registers the generation of its stable Wallet with the evidence of its API, the seller pays for a machine, and the module
//! delivers it and answers through that wallet; a restarted program goes on with the order that the restart
//! interrupted, and answers again to the wallet that could not run its answer (W6). The Nitro document, the
//! hosting provider's console and the machine's miner are synthetic.

use super::*;
use crate::orders::wallet_send_arguments;
use crate::orders::{order_label, PackageIds, MODULE_RELEASE_ADDED};
use tee_seller::stand::StandEvents;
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
    println!("waits for {what}");
    loop {
        if let Some(found) = find().await {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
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
    async fn wallet_key(&self, wallet: &[u8; 64], order: u64) -> Result<Option<[u8; 32]>, String> {
        self.0.wallet_key(wallet, order).await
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
    async fn register(
        &self,
        call: &crate::orders::ModuleCall,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        self.0.register(call).await
    }
}

/// A module program that its operator has bound, with its API.
struct Program {
    module: Arc<Deployment>,
    chain: Arc<Answers>,
    inputs: ChainInputs,
    task: JoinHandle<Result<(), String>>,
}

struct Run {
    record: Value,
    client: reqwest::Client,
}

impl Run {
    fn new() -> Self {
        // A wait of the run ends with its fact. A program that panicked gives none, so its panic ends the run.
        let print = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            print(panic);
            std::process::exit(101);
        }));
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
    async fn start(
        &self,
        identity: &'static str,
        seed: &[u8; 32],
        console: Arc<Mutex<State>>,
    ) -> Program {
        let time = self.record["time"].as_u64().unwrap();
        let attestor = Arc::new(SyntheticNitro(time));
        let release = hex::decode(self.text("module_release")).unwrap();
        let release = release.try_into().unwrap();
        let mut module = verifier_flow::unbound_for_release(console, release, attestor, time);
        let core = &mut Arc::get_mut(&mut module).unwrap().core;
        core.set_test_signing_key(seed);
        assert_eq!(
            hex::encode(core.signing_pubkey()),
            self.record["keys"][identity].as_str().unwrap()
        );
        let inputs = ChainInputs {
            nitro_verifier: self.shared("tee_verifier_nitro"),
            code_store: self.shared("code_store"),
            package_ids: PackageIds::from_hex(self.text("ids")).unwrap(),
        };
        let endpoint = self.text("endpoint").to_owned();
        let account = inputs.wallet_of(&inputs.module_id());
        let chain = LocalStandChain::remote(self.client.clone(), endpoint, inputs.clone())
            .with_wallet(account, identity);
        let chain = Arc::new(Answers(chain, Mutex::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(crate::runtime::serve_orders(
            module.clone(),
            listener,
            chain.clone(),
            inputs.clone(),
            std::future::pending(),
        ));

        // T §22.5: the module operator, GOSH, binds the module and gives it the console's credential.
        let api = format!("{base}/v1");
        let status = answered(self.client.get(format!("{api}/status"))).await;
        let owner_contract = chain_owner(self.text("gosh"));
        let [network, _] = owner_contract;
        let binding = binding_request_to(&owner(), &status, network, owner_contract);
        answered(self.client.put(format!("{api}/operator")).json(&binding)).await;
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
            inputs,
            task,
        }
    }

    /// V8, D1, D2: the operator installs the key of this start, and the module registers itself through its wallet.
    async fn register(&self, program: &Program) {
        let inputs = &program.inputs;
        let key = program.module.core.signing_pubkey();
        let wallet = inputs.wallet_of(&inputs.module_id());
        let account = format!(
            "{}:{}",
            hex::encode(&wallet[..32]),
            hex::encode(&wallet[32..])
        );
        let own = |view: &ChainSnapshot| {
            let authority = view.module_authority.as_ref();
            authority.is_some_and(|proof| proof.operational_key == key)
        };
        let installed = async || own(&program.chain.snapshot().await.unwrap());
        // The registration of an earlier start, with another key, is not this module's.
        let active = async || {
            let view = program.chain.snapshot().await.unwrap();
            own(&view) && view.registration_active
        };
        assert!(!active().await);
        if !installed().await {
            self.relay(program, &account, "wallet.set_operational_key", &key)
                .await;
        }
        until("the module's own registration", async || {
            active().await.then_some(())
        })
        .await;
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
        let call = call.to_string().into_bytes();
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
        self.send_later(0, program, role, to, method, body, value)
            .await;
    }

    /// `send` in a block `after` seconds later than the stand's time.
    #[allow(clippy::too_many_arguments)]
    async fn send_later(
        &self,
        after: u32,
        program: &Program,
        role: &str,
        to: &[u8; 64],
        method: &str,
        body: &str,
        value: impl FnOnce(u64) -> u128,
    ) {
        let body = [&(body.len() as u32).to_le_bytes()[..], body.as_bytes()].concat();
        let value = value(tee_market_api::FUEL as u64);
        let fuel = tee_market_api::message_fuel(tee_seller::method_id(method), &body);
        let args = wallet_send_arguments(to, method, value, fuel, &body);
        let wallet = self.wallet(role);
        let chain = &program.chain.0;
        let sent = chain.submit_later(after, role, &wallet, "wallet.send", args);
        sent.await.unwrap();
    }

    /// R2: the body of an order of this miner release and the price of its machine.
    fn priced(&self, release: &str) -> (String, u128) {
        let body = json!({"provider":1,"release_id":release}).to_string();
        let price = u128::from(self.record["price"].as_u64().unwrap());
        (body, price)
    }

    /// R2, W1: the seller of the wallet of `role` pays for a machine with this miner release.
    async fn order(&self, program: &Program, role: &str, release: &str) {
        let (body, price) = self.priced(release);
        let order = self.shared("miner_order");
        self.send(program, role, &order, "miner.order.order", &body, |_| {
            price + tee_market_api::MINER_ORDER_REFUND_FUNDING + 100_000
        })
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
    let seed = b"the seed of the module's wallet.";
    let program = run.start("user", seed, console.clone()).await;
    run.register(&program).await;
    // D1, D2, V12: the module delivers the machine that each seller pays for: the seller's and
    // the second seller's of the market run, the wallet of `user`.
    // T §22, "Deployment order": the first order names an older miner release, which the network
    // admitted and the module's image does not have. It gets the image's release, and the
    // delivery frees its wallet: the next test orders from the same one.
    let current = hex::encode(Sha256::digest(IMAGE));
    // R2, W1: before them, the chain refuses one unit less than the price and returns it.
    let (body, price) = run.priced(&current);
    let order = run.shared("miner_order");
    run.send(&program, "user", &order, "miner.order.order", &body, |_| {
        price - 1
    })
    .await;
    let sellers = [("developer", run.text("older_release")), ("user", &current)];
    for (seller, release) in sellers {
        run.order(&program, seller, release).await;
    }
    let results = run.results(&program, 2).await;
    for (seller, _) in sellers {
        let delivered =
            |result: &DeployResult| (result.kind, result.wallet) == (0, run.wallet(seller));
        assert!(results.iter().any(delivered), "{seller}");
    }
    // The module read no order of the refused payment and started nothing for it.
    let orders = program.chain.snapshot().await.unwrap().orders;
    let numbers: Vec<_> = orders.iter().map(|order| order.order).collect();
    assert_eq!(numbers, [1, 2]);
    let calls = console.lock().unwrap().calls.clone();
    assert_eq!(calls.iter().filter(|call| *call == "deploy").count(), 2);
    program.task.abort();
}

#[tokio::test]
#[ignore = "tests/e2e/market_run.py runs it over a local stand"]
async fn a_restarted_module_keeps_the_interrupted_order_pending() {
    let run = Run::new();
    let console = state(vec![
        Attempt::SuccessOn("124"),
        Attempt::Success,
        Attempt::Success,
    ]);
    let seed = b"the seed of the module's wallet.";
    let program = run.start("user", seed, console.clone()).await;
    // The first test's machines and the daughters of the trade step.
    let answered = program.chain.snapshot().await.unwrap().results.len();
    let release = hex::encode(Sha256::digest(IMAGE));
    // W6: the first seller's wallet spends its SHELL before its machine comes. A first call shows what one costs.
    // After the second it keeps its storage rent of 100 s, not of the next 300 s, so it does not run the success.
    let (poor, seller) = (run.wallet("developer"), run.wallet("user"));
    let before_answer = program.module.orders.lock().await;
    run.order(&program, "developer", &release).await;
    let endpoint = run.text("endpoint").to_owned();
    let stand = StandEvents::through(run.client.clone(), endpoint).unwrap();
    let (before, _) = stand.funds(&poor).await.unwrap().unwrap();
    run.send(&program, "developer", &seller, "receive", "{}", |_| 0)
        .await;
    let (shell, rent) = stand.funds(&poor).await.unwrap().unwrap();
    let spent = shell - (before - shell) - 100 * u128::from(rent.bytes);
    run.send(&program, "developer", &seller, "receive", "{}", |_| spent)
        .await;
    run.send_later(300, &program, "user", &seller, "receive", "{}", |_| 0)
        .await;
    drop(before_answer);
    run.results(&program, answered + 1).await;
    let (shell, rent) = stand.funds(&poor).await.unwrap().unwrap();
    assert!(shell == 0 && rent.due > 0, "{shell} {rent:?}");

    // The registered program ends while the console works on its attempt, which leaves a machine and an image.
    console.lock().unwrap().deployment_delay = Some(RETRY);
    run.order(&program, "user", &release).await;
    let orders = program.chain.snapshot().await.unwrap().orders;
    let number = orders.iter().map(|order| order.order).max().unwrap();
    until("an attempt", async || {
        let state = console.lock().unwrap();
        state
            .calls
            .iter()
            .filter(|call| *call == "deploy")
            .nth(1)
            .map(|_| ())
    })
    .await;
    assert_eq!(program.chain.1.lock().unwrap().len(), 1);
    program.task.abort();
    let left = ConsoleResources {
        machine_ids: vec!["123".into()],
        image_ids: vec!["455".into()],
    };
    let label = order_label(&run.shared("miner_order"), number);
    {
        let mut console = console.lock().unwrap();
        console.labelled.insert(label, left);
        // The machine of the interrupted attempt never answers; the certified one does, at its own port.
        console.ports.pop();
    }
    let deploys = || {
        let state = console.lock().unwrap();
        state.calls.iter().filter(|call| *call == "deploy").count()
    };
    let before = deploys();

    // D2: the operator installs the new start's key on the same account.
    let seed = b"the seed of the package's owner.";
    let program = run.start("package-owner", seed, console.clone()).await;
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
    // Nor does the wallet that still has no SHELL get another answer.
    assert!(sent().is_empty());
    assert_eq!(deploys(), before);
    run.results(&program, answered + 1).await;
    // D1: a jump above can cut short the program's wait for the chain, which it repeats after
    // the pause; the clock passes it too.
    if !program.module.status()["order_worker"]["wait_error"].is_null() {
        let _idle = program.module.orders.lock().await;
        tokio::time::pause();
        tokio::time::advance(RETRY).await;
        tokio::time::resume();
    }

    // W6: once it can pay its rent, it gets a new answer for the same machine; nothing is bought.
    run.send_later(1, &program, "user", &poor, "receive", "{}", |_| spent)
        .await;
    let again = run.results(&program, answered + 2).await;
    let of_poor = again.iter().filter(|result| result.wallet == poor);
    let last = of_poor.max_by_key(|result| (result.order, result.attempt));
    let last = last.map(|result| (result.kind, result.attempt, result.machine_id_sha256));
    assert_eq!(last, Some((0, 2, Sha256::digest("124").into())));
    assert_eq!((sent().len(), deploys()), (1, before));

    // D1, K3: another admitted module release ends the program.
    let added = hex::decode(run.text("next_release")).unwrap();
    let store = run.record["shared"]["code_store"].as_str().unwrap();
    run.relay(&program, store, "code_store.add", &added).await;
    let ended = program.task.await.unwrap();
    assert_eq!(ended.unwrap_err(), MODULE_RELEASE_ADDED);
}
