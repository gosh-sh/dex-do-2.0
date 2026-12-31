//! The customer example brings what is left in the inference Wallet of a closed rental back.

use super::withheld::inference_world;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tee_buyer::{sdk, Sent as Handed, Wallet};
use tee_market_api::{Encode as _, ACCOUNT_MINIMUM};

/// The events of an inference Wallet of `inference_request`: its Init, and each owner's key after it.
fn authority(keys: &[[u8; 32]]) -> (A64, Vec<Event>) {
    let r = release();
    let order = prepare(&r, &inference_request()).unwrap();
    let id = tee_seller::daughter_chain::session_wallet_id(&order.payer, &order.address);
    let wallet = r.seller_wallet(&id).unwrap();
    let init = wallet_init(&wallet, &id, 0xb1);
    let mut rows = vec![init.clone()];
    for (generation, key) in std::iter::once(&[0; 32]).chain(keys).enumerate() {
        let mut row = install(&order, &wallet, key);
        row.seq = init.seq + 1 + generation as u32;
        let field = row.fields.iter_mut().find(|f| f.name == "generation");
        field.unwrap().value = Some(generation.to_string());
        if generation == 0 {
            row.kind = "EXTERNAL".into();
            row.tx_hash = init.tx_hash.clone();
            row.block_id = init.block_id.clone();
        } else {
            row.tx_hash = format!("{:02x}", 0xe0 + generation).repeat(32);
        }
        rows.push(row);
    }
    (wallet, rows)
}

/// Interfaces §2: the program takes the policy that its description shows.
#[test]
fn the_described_policy_is_canonical() {
    let text = include_str!("../../examples/rent_on_network.rs");
    let line = text
        .lines()
        .find(|line| line.contains("max_total_spend\":"));
    let policy = line.unwrap().trim_start_matches("//! ");
    let policy = policy.replace("https://PROVIDER", "https://provider.example");
    sandbox_records::InferencePolicy::from_canonical(policy.as_bytes()).unwrap();
}

/// GOSH Sandbox §5, W1: after the close one owner call, without money, puts the customer's key in the
/// place of the machine's. A restart and a silent network send no second one, and a Wallet that
/// nobody funded is left alone.
#[tokio::test(start_paused = true)]
async fn the_customers_key_replaces_the_machines_once() {
    let r = release();
    let order = prepare(&r, &inference_request()).unwrap();
    let seed = [0x33; 32];
    let sealed = crate::capsule::seal(&recovery_key(), &r.network, &order.address, &seed).unwrap();
    let init = Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 4,
    };
    let world = inference_world(&seed, &sealed, init);
    let (mut client, chain, seen, _) = client_of(world, Submission::Accepted, envd_answers());
    let dir = tempfile::tempdir().unwrap();
    let restart = || crate::sandbox::ProvedEvents::with_funding_dir(dir.path().into());
    client.proved = restart();
    seen.lock().unwrap().capsule = Some(sealed);
    let machine = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let customer = public(3);
    let show = |keys: &[[u8; 32]]| {
        chain.state.lock().unwrap().module_more = vec![authority(keys)];
    };
    show(&[]);
    let sandbox = client.create(&inference_request(), &key(ACCESS)).await;
    let sandbox = sandbox.unwrap();
    // An open rental keeps its key.
    let open = client.take_inference(&order, &customer).await;
    assert!(matches!(open, Err(Error::State(_))));
    // The Wallet refuses the call with the key and the money: the program names the status and ends.
    let refusal = |status| {
        let mut row = chain
            .world
            .close_failed(status, chain.state.lock().unwrap().nonce);
        let to = authority(&[]).0;
        let field = row.fields.iter_mut().find(|f| f.name == "to").unwrap();
        field.value = Some(format!(
            "{}:{}",
            hex::encode(&to[..32]),
            hex::encode(&to[32..])
        ));
        chain.state.lock().unwrap().failures = vec![row];
    };
    let funded = async {
        let refused = async {
            while chain.state.lock().unwrap().installs.is_empty() {
                tokio::task::yield_now().await;
            }
            refusal(31);
        };
        tokio::join!(
            rent_on_network::fund(&client, &sandbox, &RECOVERY_SECRET, 5),
            refused
        )
        .0
    };
    assert_eq!(funded.await, Err(Error::Failed(31)));
    client.kill(&order).await.unwrap();
    // Nothing went in: the call was refused, or the chain shows no creation of the Wallet at all.
    assert_eq!(client.take_inference(&order, &customer).await, Ok(None));
    chain.state.lock().unwrap().module_more.clear();
    client.proved = restart();
    assert_eq!(client.take_inference(&order, &customer).await, Ok(None));
    {
        let mut state = chain.state.lock().unwrap();
        state.installs.clear();
        state.failures.clear();
    }

    show(&[machine]);
    for _ in 0..2 {
        client.proved = restart();
        chain.state.lock().unwrap().failing_reads = 1;
        let silent = client.take_inference(&order, &customer).await;
        assert!(matches!(silent, Err(Error::Transport(_))), "{silent:?}");
        let asked = client.take_inference(&order, &customer).await;
        assert_eq!(asked, Err(Error::Unresolved));
    }
    {
        let state = chain.state.lock().unwrap();
        assert_eq!(state.installs.len(), 1);
        let call = &state.installs[0];
        assert_eq!((call.to, call.value), (authority(&[]).0, 0));
        assert_eq!(call.body["bytes"], hex::encode(customer));
    }
    // The Wallet refused the call: the program says so once, and its next start sends a new one.
    refusal(7);
    let refused = rent_on_network::take(&client, &order, &customer).await;
    assert_eq!(refused, Err(Error::Failed(7)));
    chain.state.lock().unwrap().failures.clear();
    let asked = client.take_inference(&order, &customer).await;
    assert_eq!(asked, Err(Error::Unresolved));
    assert_eq!(chain.state.lock().unwrap().installs.len(), 2);
    // This call never ran: the program sends it again and waits until the chain shows the key.
    chain.state.lock().unwrap().overtaken = true;
    client.proved = restart();
    let taken = async {
        let shown = async {
            while chain.state.lock().unwrap().installs.len() < 3 {
                tokio::task::yield_now().await;
            }
            chain.state.lock().unwrap().overtaken = false;
            show(&[machine, customer]);
        };
        tokio::join!(rent_on_network::take(&client, &order, &customer), shown).0
    };
    assert_eq!(taken.await, Ok(Some(authority(&[]).0)));
    assert_eq!(chain.state.lock().unwrap().installs.len(), 3);
}

const OWN: A64 = [7; 64];
const MAIN: A64 = [0x4d; 64];
const SHELL: u128 = tee_market_api::FEE_UNIT;
/// What a call takes beside its value, and the least balance of the Wallet.
const BESIDE: u128 = 8 * SHELL + ACCOUNT_MINIMUM;
/// What comes back of 150 SHELL: the Wallet keeps 2 SHELL (M G8).
const BACK: u128 = 150 * SHELL - BESIDE - SHELL;
/// Two seconds of storage of the Wallet's 663 bytes, which the transfer pays after the balance was read.
const RENT: u128 = 2 * 663;

/// The inference Wallet of a closed rental with one open deal.
struct Rest {
    book: A64,
    stream: A64,
    /// The money in the Wallet and in the deal.
    held: Mutex<(u128, u128)>,
    closes: AtomicUsize,
    transfers: Mutex<Vec<(A64, u128)>>,
    rows: Mutex<Vec<tee_seller::Event>>,
    /// The requests so far and the one without an answer.
    asked: AtomicUsize,
    silent: usize,
    views: AtomicUsize,
}

impl Rest {
    fn answers(&self) -> bool {
        self.asked.fetch_add(1, SeqCst) + 1 != self.silent
    }
    fn row(&self, source: A64, name: &str, data: serde_json::Value) {
        let mut rows = self.rows.lock().unwrap();
        let id = vec![rows.len() as u8 + 1];
        rows.push(tee_seller::Event {
            id,
            source,
            name: name.into(),
            data,
            block_time: 1,
            chain_order: Default::default(),
        });
    }
}

#[async_trait]
impl Wallet for Rest {
    async fn deploy(&self) {}
    async fn send(&self, to: A64, method: &str, _: Vec<u8>, value: u128) -> Handed {
        if !self.answers() {
            return Handed::Refused;
        }
        let nonce = self.rows.lock().unwrap().len() as u64;
        if method == "stream.close" {
            if self.held.lock().unwrap().0 < BESIDE {
                return Handed::Refused;
            }
            assert_eq!(to, self.stream);
            self.closes.fetch_add(1, SeqCst);
            let mut held = self.held.lock().unwrap();
            held.0 += std::mem::take(&mut held.1);
            let stream = hex::encode(self.stream);
            let book = self.book;
            let ended = serde_json::json!({ "stream": stream });
            self.row(book, "tee.stream.ended", ended);
            let ended = serde_json::json!({"stream": stream, "refunded": "5"});
            self.row(OWN, "tee.deal.ended", ended);
        } else {
            assert_eq!(method, "receive");
            self.held.lock().unwrap().0 -= value + BESIDE - ACCOUNT_MINIMUM + RENT;
            self.transfers.lock().unwrap().push((to, value));
        }
        self.row(OWN, "tee.wallet.sent", serde_json::json!({"nonce": nonce}));
        Handed::Unknown(Some(nonce))
    }
    async fn shortfall(&self, value: u128) -> Option<(u128, u128)> {
        let held = self.held.lock().unwrap().0;
        (self.answers() && held < value + BESIDE).then_some((value + BESIDE, held))
    }
    async fn balance(&self, _: A64) -> Option<u128> {
        Some(self.held.lock().unwrap().0)
    }
    async fn account_data(&self, _: A64) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<tee_seller::Event>, u64) {
        self.event_view().await.unwrap_or_default()
    }
    async fn event_view(&self) -> Option<(Vec<tee_seller::Event>, u64)> {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if !self.answers() {
            return None;
        }
        // The Book comes later than the other events.
        let rows = self.rows.lock().unwrap().clone();
        let late = self.views.fetch_add(1, SeqCst) < 3;
        let shown = |row: &tee_seller::Event| !late || row.source != self.book;
        Some((rows.into_iter().filter(shown).collect(), 1))
    }
    async fn not_consumed(&self, _: u64, _: A64) -> bool {
        false
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: A64) {}
    async fn initialized_stream(&self, _: A64, _: A64, _: u64) -> Option<([u8; 32], Vec<u8>)> {
        None
    }
}

/// The Wallet's own events: an order that failed and one that opened the deal.
fn orders() -> Vec<Event> {
    let number = |name, value: u64| field(name, "u64", &value.to_string());
    let order = tee_seller::method_id("market.order");
    let sent = |nonce| vec![number("method", order), number("nonce", nonce)];
    let mut rows = vec![
        event(&OWN, "tee.wallet.sent", vec![], sent(1)),
        event(&OWN, "tee.wallet.sent", vec![], sent(2)),
        event(
            &OWN,
            tee_seller::sandbox::CALL_FAILED,
            vec![],
            vec![number("nonce", 1)],
        ),
    ];
    for (at, row) in rows.iter_mut().enumerate() {
        row.seq = at as u32;
    }
    rows
}

async fn returned(silent: usize, held: u128) -> (Arc<Rest>, u128, u128) {
    let (sandboxes, chain, ..) = client(Submission::Accepted, envd_answers());
    chain.state.lock().unwrap().module_more = vec![(OWN, orders())];
    let packages = tee_seller::k1::PackageIds::fresh([7; 352]);
    let (gosh, model) = ([8; 32], "model".to_owned());
    let book = tee_seller::k1::book(&packages, &gosh, &model, 0);
    let mut stream = book;
    stream[32..].fill(0x24);
    let wallet = Arc::new(Rest {
        book,
        stream,
        held: Mutex::new((held, 50 * SHELL)),
        closes: AtomicUsize::new(0),
        transfers: Mutex::default(),
        rows: Mutex::default(),
        asked: AtomicUsize::new(0),
        silent,
        views: AtomicUsize::new(0),
    });
    // S1 after the Book's DApp: the Stream's account, the seller, the buyer, two keys and the numbers.
    let mut terms = [&stream[32..], &[0x25; 64], &OWN, &[5; 64], &[6; 64]].concat();
    for number in [50u64, 1] {
        terms.extend(number.to_be_bytes());
    }
    terms.extend(50u128.to_be_bytes());
    terms.push(32);
    terms.extend([0x26; 32]);
    let opened = serde_json::json!({"stream": hex::encode(stream), "terms": hex::encode(&terms)});
    wallet.row(book, "tee.stream.deployed", opened);
    let prices = tee_market_api::Prices {
        input: 1,
        cached: 1,
        write_short: 1,
        write_long: 1,
        output: 1,
    };
    let rates = tee_market_api::Rates::from_chat(vec![tee_market_api::RateRow {
        up_to: 4096,
        prices,
    }]);
    let rates = serde_json::json!({"stream": hex::encode(stream), "part": 1, "parts": 1,
        "rates": hex::encode(rates.to_bytes())});
    wallet.row(book, "tee.stream.rates", rates);
    let disk = tempfile::tempdir().unwrap();
    let start = || {
        let setup = sdk::Setup {
            address: OWN,
            parameters: [6; 64],
            packages,
            gosh,
            fees: tee_seller::Fees {
                rent_per_day: 86_400,
                payout: 3,
                invoice_report: 0,
                work: 4,
                deploy: 11,
            },
            disk: disk.path().into(),
        };
        sdk::Client::start(wallet.clone(), setup)
    };
    let models = [model];
    let block = std::time::Duration::from_secs(1);
    let rest = |client: sdk::Client| {
        let (wallet, models, sandboxes) = (wallet.clone(), &models, &sandboxes);
        async move {
            rent_on_network::return_rest(sandboxes, &client, &*wallet, models, [OWN, MAIN], block)
                .await
        }
    };
    let first = start().await;
    let first = if held < BESIDE {
        // The Wallet cannot pay the close: the program names what it lacks and waits until it is there.
        let sent = async {
            let deal = (book, stream);
            let lacks =
                || async { rent_on_network::lacks(&first.view(), &*wallet, OWN, deal).await };
            while first.view().now == 0 || first.view().events.len() < 2 {
                tokio::time::sleep(block).await;
            }
            for _ in 0..5 {
                tokio::time::sleep(block).await;
                assert_eq!(lacks().await, Some((BESIDE, held)));
            }
            assert_eq!(wallet.closes.load(SeqCst), 0);
            wallet.held.lock().unwrap().0 = 100 * SHELL;
            assert_eq!(lacks().await, None);
        };
        tokio::join!(
            rent_on_network::return_rest(&sandboxes, &first, &*wallet, &models, [OWN, MAIN], block),
            sent
        )
        .0
    } else {
        rest(first).await
    };
    // The program stopped before it deleted its order: the next start finds nothing to send.
    let again = rest(start().await).await;
    (wallet, first, again)
}

/// Whichever one request gets no answer, the deal of the sandbox is closed, the rest of its Wallet comes back
/// in one transfer, and a second start sends nothing.
#[tokio::test(start_paused = true)]
async fn the_rest_of_the_inference_wallet_comes_back_once() {
    let requests = returned(0, 100 * SHELL).await.0.asked.load(SeqCst);
    assert!(requests > 5);
    for silent in 0..=requests {
        let (wallet, first, again) = returned(silent, 100 * SHELL).await;
        assert_eq!((first, again), (BACK, 0), "request {silent}");
        assert_eq!(wallet.closes.load(SeqCst), 1, "request {silent}");
        let sent = wallet.transfers.lock().unwrap().clone();
        assert_eq!(sent, [(MAIN, BACK)], "request {silent}");
    }
}

/// M G8: the storage rent does not bring the Wallet below 1 SHELL when its rest has come back.
#[tokio::test(start_paused = true)]
async fn the_inference_wallet_stays_above_the_minimum_after_the_return() {
    let (wallet, ..) = returned(0, 100 * SHELL).await;
    let held = wallet.held.lock().unwrap().0;
    assert!(held >= ACCOUNT_MINIMUM, "{held}");
}

/// A Wallet without the SHELL for the close gets it from the customer, and the return goes on.
#[tokio::test(start_paused = true)]
async fn the_return_goes_on_once_the_wallet_can_pay_the_close() {
    let (wallet, first, again) = returned(0, BESIDE - 1).await;
    assert_eq!((first, again), (BACK, 0));
    assert_eq!(wallet.closes.load(SeqCst), 1);
}
