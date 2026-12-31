//! M S5, C6, P12, P15 together: the real miner and seller program, the buyer client and the stream
//! contract's own code, on one simulated chain time.
use super::*;
#[path = "session.rs"]
mod session;
use avm_contract_sdk::Caller;
use common::testing::{self, Call};
use tee_buyer::{Buyer, Kept, Sent, Wallet};
use tee_market_api::{
    codec::Fixed as _, method, status, Address, ClosedArgs, Decode, Encode, EndedArgs, EpochTotals,
    Rates, Registration, StreamState, StreamTerms, ROLE_STREAM, SHELL_CURRENCY_ID,
};

const PACKAGES: tee_seller::k1::PackageIds = tee_seller::k1::PackageIds::fresh([7; 352]);
const GOSH: [u8; 32] = [8; 32];

/// The account of one stream contract, and what it did.
pub(super) struct Contract {
    pub(super) stream: [u8; 64],
    chain: Arc<LocalWalletAndStream>,
    account: Mutex<Account>,
}

#[derive(Default)]
struct Account {
    data: Vec<u8>,
    balance: u128,
    /// What the buyer client's event view holds.
    events: Vec<Event>,
    /// The method of every accepted call and the balance before and after it.
    steps: Vec<(u64, u128, u128)>,
    /// The last handover that the seller sent.
    handover: Value,
    /// The status of every refused call.
    refused: Vec<u32>,
    /// The numbers and the amount of every accepted invoice.
    invoices: Vec<(Vec<u64>, u128)>,
    empty_bills: usize,
    top_ups: u128,
    seller: u128,
    buyer: u128,
}

impl Contract {
    fn now(&self) -> u64 {
        (chain_now() as i64 + self.chain.clock_skew.load(Ordering::SeqCst)) as u64
    }

    fn state(&self) -> StreamState {
        StreamState::from_bytes(&self.account.lock().unwrap().data[1..]).unwrap()
    }

    pub(super) fn native(&self) -> tee_seller::NativeAccount {
        let account = self.account.lock().unwrap();
        tee_seller::NativeAccount {
            code: [0; 32],
            shell: account.balance,
            nackl: 0,
            data: account.data.clone(),
            time_ms: u64::MAX,
        }
    }

    /// An event of the chain, for the views of both programs.
    fn event(&self, account: &mut Account, source: [u8; 64], name: &str, data: Value) {
        let mut event = ev(source, name, data);
        event.block_time = self.now();
        account.events.push(event.clone());
        self.chain.events.lock().unwrap().push(event);
        self.chain.wallet_event.notify_one();
    }

    /// One internal message to the contract at the chain's time.
    fn deliver(&self, from: [u8; 64], method: u64, body: Vec<u8>, value: u128) -> u32 {
        let mut guard = self.account.lock().unwrap();
        let account = &mut *guard;
        let mut call = Call::new(
            common::avm(Address(self.stream)),
            Caller::Internal(common::avm(Address(from))),
            method,
            body,
            self.now() as u32,
        );
        if value > 0 {
            call.value = vec![(SHELL_CURRENCY_ID, value)];
        }
        call.balance = vec![(SHELL_CURRENCY_ID, account.balance + value)];
        let out = testing::call::<::stream::Stream>(&account.data, call);
        if out.status_code != 0 {
            account.refused.push(out.status_code);
            return out.status_code;
        }
        let before = account.balance;
        account.balance += value;
        account.data = testing::state(&out);
        for event in &out.event_intents {
            let data = match event.event_name.as_str() {
                "tee.stream.closing" => json!({
                    "requested_at":testing::field(event, "requested_at").unwrap() as u64}),
                "tee.stream.empty_invoice" => {
                    account.empty_bills += 1;
                    json!({"last_activity":testing::field(event, "last_activity").unwrap() as u64})
                }
                "tee.stream.topped_up" => {
                    account.top_ups += value;
                    json!({})
                }
                "tee.stream.funded" => {
                    let amount = testing::field(event, "amount").unwrap();
                    json!({"amount":amount.to_string()})
                }
                "tee.stream.handover" => account.handover.clone(),
                other => panic!("unexpected event {other}"),
            };
            self.event(account, self.stream, &event.event_name, data);
        }
        let book = book_at(self.stream);
        for sent in &out.outbound_intents {
            let amount: u128 = sent.extra.iter().map(|extra| extra.amount).sum();
            // G6: a message costs its amount, the FUEL of its receiver and the delivery.
            account.balance -= amount + sent.fuel_fee_shells + tee_market_api::DELIVERY_FEE;
            let to = common::addr(sent.destination).0;
            match sent.method_id {
                method::RECEIVE if to == fixture::SELLER_WALLET => account.seller += amount,
                method::RECEIVE if to == fixture::BUYER_WALLET => account.buyer += amount,
                method::MARKET_CLOSED => {
                    let report = ClosedArgs::from_body(&sent.body).unwrap();
                    let numbers = report.list.rows.iter().map(|row| row.n).collect();
                    account.invoices.push((numbers, report.amount));
                    let data = json!({"stream":hex::encode(self.stream),
                        "seller_wallet":hex::encode(fixture::SELLER_WALLET),
                        "count":report.list.rows.len(),
                        "report_hash":hex::encode(report.report_hash),"commission":"0",
                        "rows":fixture::rows(&report.list),"amount":report.amount.to_string()});
                    self.event(account, book, "tee.request.closed", data);
                }
                method::MARKET_ENDED => {
                    let ended = EndedArgs::from_body(&sent.body).unwrap();
                    let data = json!({"stream":hex::encode(self.stream),
                        "seller_wallet":hex::encode(ended.seller_wallet.0),
                        "handover":u64::from(ended.handover)});
                    self.event(account, book, "tee.stream.ended", data);
                }
                _ => {}
            }
        }
        account.steps.push((method, before, account.balance));
        0
    }

    /// W1: the seller wallet sends `call`, with its own registration in the place left for it.
    pub(super) fn seller_sends(&self, nonce: u64, call: &WalletCall) {
        let message = call.send_body(0).unwrap();
        let mut at = &message[4 + 64..];
        let mut take = |n: usize| {
            let (head, rest) = at.split_at(n);
            at = rest;
            head.to_vec()
        };
        let method_id = u64::from_le_bytes(take(8).try_into().unwrap());
        let amounts = u32::from_le_bytes(take(4).try_into().unwrap()) as usize;
        let value = match take(20 * amounts) {
            none if none.is_empty() => 0,
            one => u128::from_le_bytes(one[4..20].try_into().unwrap()),
        };
        take(16 + 4);
        let mut body = at.to_vec();
        if method_id == method::STREAM_INVOICE {
            let terms = self.state().terms.seller;
            let registration = Registration {
                miner_pubkey: terms.miner_pubkey,
                tls_spki_sha256: terms.tls_spki_sha256,
                platform: 1,
                release_id: [1; 32],
                issued_at: 0,
                expires_at: self.now() + 86_400,
            }
            .to_bytes();
            assert_eq!(registration.len(), Registration::LEN);
            body[4..4 + registration.len()].copy_from_slice(&registration);
        }
        if call.method == "handover" {
            self.account.lock().unwrap().handover = call.body.clone();
        }
        self.deliver(fixture::SELLER_WALLET, method_id, body, value);
        if call.method != "invoice" {
            self.chain.events.lock().unwrap().push(ev(
                fixture::SELLER_WALLET,
                "tee.wallet.sent",
                json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()}),
            ));
            self.chain.wallet_event.notify_one();
        }
    }

    async fn until(&self, what: &str, done: impl Fn(&StreamState, &Account) -> bool) {
        let wait = async {
            while {
                let state = self.state();
                !done(&state, &self.account.lock().unwrap())
            } {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(30), wait)
            .await
            .is_err()
        {
            let account = self.account.lock().unwrap();
            panic!(
                "{what}: refused {:?}, invoices {:?}, empty bills {}, balance {}",
                account.refused, account.invoices, account.empty_bills, account.balance
            );
        }
    }
}

/// W1: the buyer's wallet on that chain, which makes one block in each `Duration`.
struct BuyerWallet(Arc<Contract>, Duration);

#[async_trait]
impl Wallet for BuyerWallet {
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], name: &str, fields: Vec<u8>, value: u128) -> Sent {
        if name == "market.next" {
            assert_eq!(to, book_at(self.0.stream));
            // The Book gives the money of the call to the stream in a later block.
            let money = value - tee_market_api::book_call_funding(method::MARKET_NEXT)
                + tee_market_api::STREAM_FUND_RETURN_FUNDING;
            let payer = Address(fixture::BUYER_WALLET);
            let body = common::abi_bytes(&tee_market_api::FundArgs { payer }.to_bytes());
            let (contract, block) = (self.0.clone(), self.1);
            tokio::spawn(async move {
                tokio::time::sleep(block).await;
                contract.deliver(to, method::STREAM_FUND, body, money);
            });
            return Sent::Unknown(None);
        }
        assert_eq!(to, self.0.stream, "{name}");
        let method = match name {
            "stream.close" => method::STREAM_CLOSE,
            "receive" => method::RECEIVE,
            other => panic!("unexpected message {other}"),
        };
        let body = common::abi_bytes(&fields);
        self.0.deliver(fixture::BUYER_WALLET, method, body, value);
        Sent::Unknown(None)
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        (account == self.0.stream).then(|| self.0.account.lock().unwrap().balance)
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        tokio::time::sleep(self.1).await;
        let events = self.0.account.lock().unwrap().events.clone();
        (events, self.0.now())
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        (account == self.0.stream).then(|| self.0.account.lock().unwrap().data.clone())
    }
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
    }
}

/// M S5, S7, C6, P15: the buyer closes his deal while a long answer runs. The seller's empty bills
/// keep the deal far beyond 20 minutes, the buyer client restores the balance that rent used up
/// with an ordinary transfer, and the answer flows to its end. It is paid once, the seller's last
/// bill ends the deal, and the rest is the buyer's at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s5_a_long_answer_of_a_closing_deal_is_paid_once_and_the_rest_returns() {
    use router::Step;
    let book = tee_seller::k1::book(&PACKAGES, &GOSH, "canonical", 0);
    let mut stream = [0x61; 64];
    stream[..32].copy_from_slice(&book[..32]);
    assert_eq!(book, book_at(stream));
    let provider = Arc::new(router::Provider::default());
    provider.script(
        "long",
        vec![
            Step::Head(200, "text/event-stream"),
            router::content("first"),
            Step::Signal("flows"),
            Step::Wait("end"),
            router::content("last"),
            router::usage("deepseek/deepseek-chat-v3.1", 1_000, 2_000, None),
            router::done(),
        ],
    );
    let deal = DealSpec {
        stream,
        model: "canonical",
        provider: fixture::PROVIDER,
        length: 4096,
        funds: 1_000_000,
    };
    let side = MinerSide::scripted(provider.clone()).await;
    let h = SellerHarness::start_on(side, vec![deal], None).await;

    // The same deal in the stream contract and in the buyer client.
    let keys = h.deals[0].keys.clone();
    let mut deployed = fixture::deal_fields(stream);
    deployed["miner_pubkey"] = json!(hex::encode(h.sign));
    deployed["tls_spki_sha256"] = json!(hex::encode(h.deals[0].tls_spki_sha256));
    deployed["context_length"] = json!(4096);
    deployed["buyer_pubkey"] = json!(hex::encode(keys.sign.verifying_key().to_bytes()));
    deployed["buyer_box_pubkey"] = json!(hex::encode(keys.box_public));
    let rates = fixture::rates(&deployed);
    let list = hex::decode(rates["rates"].as_str().unwrap()).unwrap();
    let terms = StreamTerms {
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
            rates: Rates::from_bytes(&list).unwrap(),
            provider: fixture::PROVIDER.into(),
        },
        commission_bp: 50,
        deal_money: 1_000_000,
        handover_backing: 0,
        covered: None,
        protected: None,
    };
    // G8: the deal also pays for the Book's report of the answer.
    let report = tee_market_api::economics::first_book_report_funding(&terms.seller.rates);
    let opening = tee_market_api::economics::invoice_keep() + report + 1_000_000;
    let state = StreamState {
        terms: terms.clone(),
        last_activity: chain_now(),
        ends_at: 0,
        done: false,
        handover_sent: true,
        funded: opening,
        paid: 0,
        epoch: EpochTotals {
            epoch: tee_market_api::mining_epoch(chain_now()),
            ..Default::default()
        },
        low: 1,
        window: [0; tee_market_api::WINDOW_BYTES],
        remaining_allocations: None,
    };
    let contract = Arc::new(Contract {
        stream,
        chain: h.chain.clone(),
        account: Mutex::new(Account {
            data: [&[ROLE_STREAM][..], &state.to_bytes()].concat(),
            balance: opening,
            ..Default::default()
        }),
    });
    let handover = h.wait_call("handover").await.body;
    let hash = hex::encode(Sha256::digest("canonical"));
    contract.account.lock().unwrap().events = [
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
        (book, "tee.stream.rates", rates),
        (stream, "tee.stream.funded", json!({"amount":"1000000"})),
        (stream, "tee.stream.handover", handover),
    ]
    .into_iter()
    .map(|(source, name, data)| {
        let mut event = ev(source, name, data);
        event.block_time = chain_now();
        event
    })
    .collect();
    *h.chain.contract.lock().unwrap() = Some(contract.clone());
    let disk = tempfile::tempdir().unwrap();
    let kept = Kept {
        keys,
        model: "canonical".into(),
        session: "kept".into(),
        stream: Some(stream),
        next: 2,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let buyer = Buyer::start(
        Arc::new(BuyerWallet(contract.clone(), Duration::from_millis(10))),
        fixture::BUYER_WALLET,
        fixture::PARAMETERS,
        PACKAGES,
        GOSH,
        Fees {
            rent_per_day: 86_400,
            payout: 3,
            invoice_report: 0,
            work: 4,
            deploy: 11,
        },
        disk.path().into(),
    )
    .await;
    let following = tokio::spawn(buyer.clone().follow());

    // A long answer runs, and the buyer closes the deal.
    let body = json!({"model":"canonical","messages":[],"stream":true,"script":"long"});
    let answer = h.request(1).json(&body).send().await.unwrap();
    assert_eq!(answer.status(), 200);
    let flows = || provider.signalled("flows").then_some(());
    provider.observe(flows).await.expect("the answer flows");
    buyer.close("kept", "canonical");
    contract
        .until("the deal closes", |state, _| state.ends_at != 0)
        .await;
    let closed_at = contract.now();

    // S7: the closing deal takes no `fund`, but rent uses up its balance.
    let minimum = tee_market_api::ACCOUNT_MINIMUM;
    contract.account.lock().unwrap().balance = 1_000;
    contract
        .until("the buyer client restores the balance", |_, account| {
            account.balance >= minimum
        })
        .await;

    // S5: the old end of a closing deal passes twice, and the deal lives.
    for step in 1..=5 {
        h.chain.clock_skew.store(step * 600, Ordering::SeqCst);
        let due = contract.now();
        contract
            .until("an empty bill arrives", |state, _| {
                state.last_activity >= due
            })
            .await;
    }
    assert!(contract.now() > closed_at + 2 * 1_200);
    {
        let state = contract.state();
        let account = contract.account.lock().unwrap();
        assert!(!state.done);
        assert!(account.empty_bills >= 5);
        assert!(account.invoices.is_empty());
        assert_eq!((account.seller, account.buyer), (0, 0));
        assert_eq!(account.refused, Vec::<u32>::new());
        assert_eq!(provider.outcome("long"), None);
    }

    // S3, S5: the last bill leaves the money of the close in the deal, which the client's
    // restoration to the minimum of an account does not give.
    contract.account.lock().unwrap().balance += opening;
    // W1: while the owner has cleared the key the paid answer still finishes.
    h.chain.cleared.store(true, Ordering::SeqCst);
    assert!(!h.runtime.signing_enabled().await);
    provider.release("end");
    let text = answer.text().await.unwrap();
    assert!(text.contains("first") && text.contains("last"), "{text}");
    assert_eq!(buyer::terminal_error(text.as_bytes()), None);
    h.view_applied().await;
    assert!(contract.account.lock().unwrap().invoices.is_empty());
    assert!(!contract.state().done);
    h.chain.cleared.store(false, Ordering::SeqCst);
    assert!(h.runtime.signing_enabled().await);
    contract
        .until("the last bill ends the deal", |state, _| state.done)
        .await;

    // The answer is paid once and whole; everything else is the buyer's.
    let row = verify_rows(&h.wait_call("invoice").await, h.sign, "canonical").remove(0);
    let due = terms.seller.rates.prepare().unwrap().due(&row).unwrap();
    assert!(due > 0);
    let state = contract.state();
    {
        let account = contract.account.lock().unwrap();
        assert_eq!(account.invoices, [(vec![1], due)]);
        assert_eq!((state.paid, account.seller), (due, due));
        assert!(account.top_ups >= minimum - 1_000);
        // The buyer gets the money of the deal back but for the answer and its commission; the
        // rest that the test added went to the network for the messages of the close.
        let commission = due * u128::from(terms.commission_bp) / 10_000;
        assert_eq!(account.buyer, 1_000_000 - due - commission);
        assert_eq!(account.balance, 0);
    }
    // An invoice after the end pays nothing.
    let invoice = h.wait_call("invoice").await;
    contract.seller_sends(0, &invoice);
    {
        let account = contract.account.lock().unwrap();
        assert_eq!(account.refused.last(), Some(&status::CLOSED));
        assert_eq!(account.seller, due);
    }
    let forgotten = async {
        while !Kept::read(disk.path()).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), forgotten)
        .await
        .expect("the buyer client forgets the ended deal");
    following.abort();
}

/// M S5, P15: a `close` brings exactly what the deal lacks after its rent for its last work report
/// and its end. The stream contract takes it, and refuses one base unit less without a change.
#[test]
fn s5_a_close_brings_exactly_what_the_deal_lacks() {
    use tee_market_api::{economics::stream_close_notice_routes, mining_epoch, ROUTE};
    use tee_miner_provider_api::prices::PriceList as _;
    const NOW: u64 = 1_800_000_000;
    let mut stream = [0x61; 64];
    stream[..32].copy_from_slice(&GOSH);
    let account = |silent: bool, worked: bool| {
        let state = StreamState {
            terms: StreamTerms {
                model_hash: Sha256::digest("canonical").into(),
                model_name: tee_market_api::ModelName::new(b"canonical").unwrap(),
                flags: 0,
                buyer_wallet: Address(fixture::BUYER_WALLET),
                buyer_pubkey: [1; 32],
                buyer_box_pubkey: [2; 32],
                seller: tee_market_api::Seller {
                    wallet: Address(fixture::SELLER_WALLET),
                    miner_pubkey: [3; 32],
                    tls_spki_sha256: [4; 32],
                    rates: Rates::chat([5; 32], &[(4096, [1, 0, 1, 1, 1])]),
                    provider: fixture::PROVIDER.into(),
                },
                commission_bp: 50,
                deal_money: 1_000_000,
                handover_backing: 0,
                covered: None,
                protected: None,
            },
            last_activity: if silent { NOW - 1_201 } else { NOW },
            ends_at: 0,
            done: false,
            handover_sent: true,
            funded: 1_000_000,
            paid: u128::from(worked),
            epoch: EpochTotals {
                epoch: mining_epoch(NOW) - 1,
                paid_n: u64::from(worked).try_into().unwrap(),
                amount: u64::from(worked).into(),
                ..Default::default()
            },
            low: 1,
            window: [0; tee_market_api::WINDOW_BYTES],
            remaining_allocations: None,
        };
        [&[ROLE_STREAM][..], &state.to_bytes()].concat()
    };
    let deliver = |data: &[u8], from: [u8; 64], balance: u128, value: u128| {
        let caller = Caller::Internal(common::avm(Address(from)));
        let to = common::avm(Address(stream));
        let mut call = Call::new(
            to,
            caller,
            method::STREAM_CLOSE,
            common::abi_bytes(&[]),
            NOW as u32,
        );
        call.value = vec![(SHELL_CURRENCY_ID, value)];
        call.value.retain(|(_, value)| *value > 0);
        call.balance = vec![(SHELL_CURRENCY_ID, balance + value)];
        testing::call::<::stream::Stream>(data, call).status_code
    };
    for (silent, worked) in [(true, true), (true, false), (false, true), (false, false)] {
        let data = account(silent, worked);
        let needed = if silent {
            stream_close_notice_routes()
        } else {
            0
        } + if worked { ROUTE } else { 0 };
        let from = if silent {
            fixture::SELLER_WALLET
        } else {
            fixture::BUYER_WALLET
        };
        for debt in [0, 70] {
            for balance in [0, 50, needed / 2, needed + debt, needed + debt + 9] {
                let rent = tee_seller::sandbox::Rent {
                    last_paid: NOW as u32,
                    due: debt,
                    ..Default::default()
                };
                let value =
                    tee_seller::stream_opening::close_funding(&data, balance, &rent, NOW).unwrap();
                let case = (silent, worked, debt, balance, value);
                if needed == 0 {
                    assert_eq!(value, 0, "{case:?}");
                    continue;
                }
                assert_eq!(value, (needed + debt).saturating_sub(balance), "{case:?}");
                // The chain takes the rent first, also out of the money of the message.
                let after = |value: u128| (balance + value).checked_sub(debt).unwrap();
                assert_eq!(deliver(&data, from, after(value), 0), 0, "{case:?}");
                if value > 0 {
                    let refused = deliver(&data, from, after(value - 1), 0);
                    assert_eq!(refused, status::NOT_COVERED, "{case:?}");
                }
            }
        }
    }
    // W1: rent goes on until the message can no longer run.
    let rent = tee_seller::sandbox::Rent {
        last_paid: NOW as u32,
        bytes: 1_000,
        ..Default::default()
    };
    let value = tee_seller::stream_opening::close_funding(
        &account(true, false),
        stream_close_notice_routes(),
        &rent,
        NOW,
    );
    assert_eq!(value, rent.owed(NOW + 300));
}
