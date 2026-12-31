//! M G8, C10, P10, P12, P14 together: the real miner, seller program, buyer client and stream
//! contract in one deal at the prices of a model that is on sale, over many bills.
use super::*;
use tee_buyer::sdk;
use tee_market_api::economics;

/// SHELL base units of a million tokens: input, cached input and output.
const PRICES: [u64; 3] = [1_000_000_000, 250_000_000, 4_000_000_000];
const LENGTH: u32 = 131_072;
/// C2: what the first `tee.stream.funded` of a deal at these prices has on the network.
const OPENING: u128 = 24_028_318_400;
const MAX_TOKENS: u32 = 250;

struct Session {
    h: SellerHarness,
    contract: Arc<Contract>,
    disk: TempDir,
}

impl Session {
    async fn open() -> Self {
        let book = tee_seller::k1::book(&PACKAGES, &GOSH, "canonical", 0);
        let mut stream = [0x62; 64];
        stream[..32].copy_from_slice(&book[..32]);
        let mut h = SellerHarness::start_with(vec![DealSpec {
            stream,
            model: "canonical",
            provider: fixture::PROVIDER,
            length: 4096,
            funds: 1_000_000,
        }])
        .await;
        let keys = h.deals[0].keys.clone();
        let mut deployed = fixture::deal_fields(stream);
        deployed["miner_pubkey"] = json!(hex::encode(h.sign));
        deployed["tls_spki_sha256"] = json!(hex::encode(h.deals[0].tls_spki_sha256));
        deployed["buyer_pubkey"] = json!(hex::encode(keys.sign.verifying_key().to_bytes()));
        deployed["buyer_box_pubkey"] = json!(hex::encode(keys.box_public));
        deployed["context_length"] = json!(LENGTH);
        deployed["prices"] = json!(PRICES);
        let listed = fixture::rates(&deployed);
        let rates = Rates::from_bytes(&hex::decode(listed["rates"].as_str().unwrap()).unwrap());
        let rates = rates.unwrap();
        let deposit = rates.reserve(None).unwrap();
        let opening = economics::checked_min_opening_money_for_rates(&rates, deposit, 50).unwrap()
            - tee_market_api::INIT_FEE
            - tee_market_api::CALLBACK_FEE
            - tee_market_api::STREAM_DEPLOY_ROUTE;
        assert_eq!(opening, OPENING);
        let state = StreamState {
            terms: StreamTerms {
                model_hash: Sha256::digest("canonical").into(),
                model_name: tee_market_api::ModelName::new(b"canonical").unwrap(),
                flags: 0,
                buyer_wallet: Address(fixture::BUYER_WALLET),
                buyer_pubkey: keys.sign.verifying_key().to_bytes(),
                buyer_box_pubkey: keys.box_public,
                seller: tee_market_api::Seller {
                    wallet: Address(fixture::SELLER_WALLET),
                    miner_pubkey: h.sign,
                    tls_spki_sha256: h.deals[0].tls_spki_sha256,
                    rates,
                    provider: fixture::PROVIDER.into(),
                },
                commission_bp: 50,
                deal_money: 1_000_000,
                handover_backing: 0,
                covered: None,
                protected: None,
            },
            last_activity: chain_now(),
            ends_at: 0,
            done: false,
            handover_sent: true,
            funded: OPENING,
            paid: 0,
            epoch: EpochTotals {
                epoch: tee_market_api::mining_epoch(chain_now()),
                ..Default::default()
            },
            low: 1,
            window: [0; tee_market_api::WINDOW_BYTES],
            remaining_allocations: None,
        };
        let handover = h.wait_call("handover").await.body;
        let hash = hex::encode(Sha256::digest("canonical"));
        let events = [
            (
                fixture::PARAMETERS,
                "tee.params.market",
                json!({"market":fixture::market()}),
            ),
            (
                fixture::PARAMETERS,
                "tee.params.tuning",
                json!({"tuning":fixture::tuning()}),
            ),
            (
                book,
                "tee.book.created",
                json!({"model_hash":hash,"flags":0,"model_name":"canonical"}),
            ),
            (book, "tee.stream.deployed", fixture::pack(&deployed)),
            (book, "tee.stream.rates", listed.clone()),
            (
                stream,
                "tee.stream.funded",
                json!({"amount":OPENING.to_string()}),
            ),
            (stream, "tee.stream.handover", handover),
        ];
        let contract = Arc::new(Contract {
            stream,
            chain: h.chain.clone(),
            account: Mutex::new(Account {
                data: [&[ROLE_STREAM][..], &state.to_bytes()].concat(),
                // The two notices of the opening are sent, and their unused reserves are back.
                balance: OPENING - 2 * tee_market_api::DELIVERY_FEE,
                events: events
                    .map(|(source, name, data)| ev(source, name, data))
                    .into(),
                ..Default::default()
            }),
        });
        *h.chain.contract.lock().unwrap() = Some(contract.clone());
        // The same deal in the seller program, which starts again with the fees of the market.
        for event in h.chain.executed.lock().unwrap().values_mut() {
            if event.name == "tee.stream.rates" {
                event.data = listed.clone();
            }
        }
        h.fees = Fees::market();
        h.start_again().await;
        let disk = tempfile::tempdir().unwrap();
        Kept {
            keys,
            model: "canonical".into(),
            session: "kept".into(),
            stream: Some(stream),
            next: 1,
            purchase: None,
            exposure: Default::default(),
            topped: None,
        }
        .write(disk.path());
        Self { h, contract, disk }
    }

    /// The buyer client on a chain that makes one block in each `block`.
    async fn client(&self, block: Duration) -> sdk::Client {
        let setup = sdk::Setup {
            address: fixture::BUYER_WALLET,
            parameters: fixture::PARAMETERS,
            packages: PACKAGES,
            gosh: GOSH,
            fees: Fees::market(),
            disk: self.disk.path().into(),
        };
        sdk::Client::start(Arc::new(BuyerWallet(self.contract.clone(), block)), setup).await
    }

    /// One request of the session, read to the end of its answer; the status of a refused one.
    async fn ask(client: &sdk::Client) -> u16 {
        let body = json!({"model":"canonical","session_id":"kept","stream":true,
            "max_tokens":MAX_TOKENS,"messages":[{"role":"user","content":"Hi"}]});
        let (request, answer) = client.chat(body, None).await.unwrap();
        let status = match answer {
            sdk::Answer::Stream(mut answer) => {
                while answer.chunk().await.unwrap().is_some() {}
                200
            }
            sdk::Answer::Json(status, error) => {
                println!("request {}: {status} {error}", request.n);
                status
            }
        };
        println!("request {}: {status}", request.n);
        status
    }

    /// G8: prints the free money of the deal around each bill and top-up from the step `from` on.
    fn steps(&self, from: usize) -> usize {
        let account = self.contract.account.lock().unwrap();
        for (id, before, after) in &account.steps[from..] {
            let name = match *id {
                method::STREAM_INVOICE => "bill",
                method::STREAM_FUND => "top-up",
                _ => continue,
            };
            let free = |balance: u128| {
                let free = balance as i128 - economics::invoice_keep() as i128;
                format!("{}.{:09}", free / 1_000_000_000, free % 1_000_000_000)
            };
            println!("  {name}: free {} -> {}", free(*before), free(*after));
        }
        account.steps.len()
    }

    fn count(&self, id: u64) -> usize {
        let account = self.contract.account.lock().unwrap();
        account.steps.iter().filter(|step| step.0 == id).count()
    }
}

/// C10, G8, P10: a chat of dozens of requests in one deal, over many bills. The client's top-ups
/// come in time, so no request is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c10_a_long_chat_at_the_prices_of_the_market_is_never_uncovered() {
    let s = Session::open().await;
    let client = s.client(Duration::from_millis(200)).await;
    let mut seen = 0;
    let mut refused = Vec::new();
    for n in 1..=40 {
        // Somebody reads an answer before he asks again.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let status = Session::ask(&client).await;
        if status != 200 {
            refused.push((n, status));
        }
        seen = s.steps(seen);
    }
    println!(
        "bills {}, top-ups {}",
        s.count(method::STREAM_INVOICE),
        s.count(method::STREAM_FUND)
    );
    assert_eq!(refused, []);
    assert!(!s.h.tasks.last().unwrap().is_finished());
    assert!(s.count(method::STREAM_INVOICE) > 3);
    assert!(s.count(method::STREAM_FUND) > 1);
}

/// C10: a program that asks once and ends still leaves the deal funded for the next one, which
/// goes on with it. The answer is there before the next block, so only the end of the program can
/// wait for the background work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c10_a_program_that_ends_after_one_answer_tops_its_deal_up() {
    let s = Session::open().await;
    let mut seen = 0;
    let mut answers = Vec::new();
    for _ in 0..16 {
        let client = s.client(Duration::from_secs(1)).await;
        answers.push(Session::ask(&client).await);
        client.settle().await;
        client.shutdown();
        seen = s.steps(seen);
    }
    println!(
        "bills {}, top-ups {}",
        s.count(method::STREAM_INVOICE),
        s.count(method::STREAM_FUND)
    );
    assert_eq!(answers, [200; 16]);
    assert!(s.count(method::STREAM_FUND) > 0);
}
