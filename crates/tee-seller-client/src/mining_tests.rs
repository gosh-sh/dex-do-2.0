//! B, the NACKL vote and the Boosts migration through the public SDK alone, against the market
//! contracts themselves: a native ledger runs one message per read of the chain, with its
//! balances, callbacks and internal event rings. It is no node and no measurement.
use super::*;
use avm_contract_sdk::{
    decode_event_fields, decode_message_input, AccountAddress, CallbackHeader, Caller,
    CanonicalMessage, Contract, EventIntent, EventKind, EventValue, ExternalMessage,
    InternalEventReadRequest, MessageOutput, MintContract,
};
use common::testing;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;
use tee_market_api::{
    k1, method, Address, BoostsPaidArgs, Encode, EpochTotals, RewardConfig, Shared,
    NACKL_CURRENCY_ID, PROPOSAL_CREATION_FEE, SHELL_CURRENCY_ID, VOTE_PERIOD_S,
};
use tee_seller::NativeAccount;

const NACKL: u128 = 1_000_000_000;
const SHELL: u128 = 1_000_000_000;
/// The code id that `common::testing` runs every contract with.
const CODE: [u8; 32] = [8; 32];
const MODEL: &str = "a/model";
/// A second provider.
const OTHER: &str = "https://other.example/v1";

#[derive(Clone, Copy, PartialEq)]
enum Code {
    Wallet,
    Boosts,
    Root,
    Vote,
    Catalog,
    Book,
}

struct Account {
    code: Code,
    money: BTreeMap<u32, u128>,
    state: Vec<u8>,
}

struct Message {
    /// The sender, or the key of an external message.
    from: Caller,
    to: AccountAddress,
    method: u64,
    body: Vec<u8>,
    value: Vec<(u32, u128)>,
    /// The nonce of an external message.
    nonce: u64,
    /// The handler of the callback that the sender asked for.
    request: Option<u64>,
    callback: Option<CallbackHeader>,
    reads: Vec<InternalEventReadRequest>,
}

struct Ledger {
    time: u32,
    height: u32,
    accounts: BTreeMap<[u8; 64], Account>,
    queue: VecDeque<Message>,
    /// The messages to these accounts wait.
    held: Vec<[u8; 64]>,
    log: Vec<(Event, Option<u64>)>,
    /// The events of the log that `next_events` already gave.
    given: usize,
    /// The newest internal event of each source and class.
    rings: BTreeMap<([u8; 64], u64), EventIntent>,
    /// The newest nonce of the wallet's key: AVM refuses it and every older one.
    nonce: u64,
    /// The chain lets the root mint no NACKL.
    no_minter: bool,
}

struct Net {
    market: Shared,
    ledger: Mutex<Ledger>,
    news: tokio::sync::Notify,
    /// The next external message stays in its node's queue and leaves it unexecuted.
    expires: std::sync::atomic::AtomicBool,
    /// The next external message reaches no node, and no answer comes back.
    lost: std::sync::atomic::AtomicBool,
    /// The chain runs the next external message itself, as the stand does, after a send of another
    /// program of the wallet with a later nonce.
    runs: std::sync::atomic::AtomicBool,
    /// No block runs.
    stopped: std::sync::atomic::AtomicBool,
    /// The next reads of Boosts reach a node that is behind and gives these older states.
    behind: Mutex<VecDeque<NativeAccount>>,
    /// Each read of an account gives a state one millisecond later than the one before.
    reads: std::sync::atomic::AtomicU64,
}

fn full(address: AccountAddress) -> [u8; 64] {
    [address.dapp_id, address.account_id]
        .concat()
        .try_into()
        .unwrap()
}

fn native(address: Address) -> AccountAddress {
    AccountAddress {
        dapp_id: address.dapp_id(),
        account_id: address.account_id(),
    }
}

fn run<C: Contract>(input: avm_contract_sdk::MessageInput<'_>, deploy: bool) -> MessageOutput {
    match deploy {
        true => C::init(input),
        false => C::process_message(input),
    }
}

/// The money left after the messages of `output`, each with its FUEL reserve and route (G6);
/// `None` if it does not cover them.
fn pay(mut money: BTreeMap<u32, u128>, output: &MessageOutput) -> Option<BTreeMap<u32, u128>> {
    for intent in &output.outbound_intents {
        let extra = intent.extra.iter();
        let extra = extra.map(|extra| (extra.currency_id, extra.amount));
        for (currency, amount) in extra.chain([(SHELL_CURRENCY_ID, intent.fuel_fee_shells + 1)]) {
            let held = money.entry(currency).or_default();
            *held = held.checked_sub(amount)?;
        }
    }
    Some(money)
}

impl Ledger {
    fn message(&mut self, from: Caller, to: Address, method: u64, body: Vec<u8>, value: u128) {
        self.queue.push_back(Message {
            from,
            to: native(to),
            method,
            body,
            value: vec![(SHELL_CURRENCY_ID, value)],
            nonce: 1,
            request: None,
            callback: None,
            reads: Vec::new(),
        });
    }

    /// The lock of the network that the root knows.
    fn root_knows(&mut self, root: [u8; 64], locked: u128) {
        let state = &mut self.accounts.get_mut(&root).unwrap().state;
        let mut known = mining_root::State::from_bytes(state).unwrap();
        known.total_locked = locked;
        *state = known.to_bytes();
    }

    /// The place of the next message that runs.
    fn next(&self) -> Option<usize> {
        let held = |m: &Message| self.held.contains(&full(m.to));
        self.queue.iter().position(|m| !held(m))
    }

    /// Runs the next message of the queue.
    fn step(&mut self) -> bool {
        let Some(mut m) = self.next().and_then(|at| self.queue.remove(at)) else {
            return false;
        };
        if let Caller::External(_) = m.from {
            if m.nonce <= self.nonce {
                return true;
            }
            self.nonce = m.nonce;
        }
        let (to, deploy) = (full(m.to), m.body.starts_with(b"ACDP"));
        if deploy {
            // Only the root and the wallet deploy here.
            let code = match m.from {
                Caller::Internal(from) if self.accounts[&full(from)].code == Code::Root => {
                    Code::Vote
                }
                _ => Code::Boosts,
            };
            let account = Account {
                code,
                money: BTreeMap::new(),
                state: Vec::new(),
            };
            assert!(self.accounts.insert(to, account).is_none());
        }
        self.execute(&mut m, deploy);
        true
    }

    fn execute(&mut self, m: &mut Message, deploy: bool) {
        let to = full(m.to);
        let mut call = testing::Call::new(
            m.to,
            Caller::Internal(m.to),
            m.method,
            m.body.clone(),
            self.time,
        );
        let account = self.accounts.get_mut(&to).expect("an account");
        for (currency, amount) in &m.value {
            *account.money.entry(*currency).or_default() += amount;
        }
        call.value = m.value.clone();
        call.value.retain(|(_, amount)| *amount > 0);
        call.balance = account.money.clone().into_iter().collect();
        call.seq_no = self.height;
        let mut raw = testing::raw_input(&account.state, &call);
        let state = account.state.len();
        if !m.reads.is_empty() {
            self.declare(&mut raw, &m.reads, &call, state);
        }
        let mut input = decode_message_input(&raw).unwrap();
        let CanonicalMessage::Internal(mut message) = input.message else {
            unreachable!()
        };
        input.caller = m.from;
        input.message = match m.from {
            Caller::Internal(source) => {
                message.source = source;
                message.flags |= u8::from(deploy) * 2;
                if m.callback.is_some() {
                    message.flags |= 1;
                    message.callback = m.callback;
                }
                if m.request.is_some() {
                    message.flags |= 4;
                    message.callback_handler_method_id = m.request;
                }
                CanonicalMessage::Internal(message)
            }
            Caller::External(pubkey) => CanonicalMessage::External(ExternalMessage {
                flags: u8::from(deploy) * 2,
                method_id: m.method,
                fuel_fee_shells: 0,
                nonce: m.nonce,
                created_at: self.time,
                expire_at: self.time + 100,
                destination: m.to,
                pubkey,
                extra: message.extra,
                body: message.body,
                signature: &[0; 64],
                canonical_bytes: &[],
            }),
        };
        let account = self.accounts.get_mut(&to).unwrap();
        let (mut output, minted) = match account.code {
            Code::Wallet => (run::<wallet::Wallet>(input, deploy), Vec::new()),
            Code::Boosts => (run::<boosts::Boosts>(input, deploy), Vec::new()),
            Code::Vote => (run::<mining_vote::MiningVote>(input, deploy), Vec::new()),
            Code::Catalog => (
                run::<mamaboard_catalog::MamaboardCatalog>(input, deploy),
                Vec::new(),
            ),
            Code::Book => (run::<::book::Book>(input, deploy), Vec::new()),
            Code::Root if deploy => (run::<mining_root::MiningRoot>(input, true), Vec::new()),
            Code::Root => mining_root::MiningRoot::process_mint_message(input),
        };
        avm_contract_sdk::encode_message_output(&output).expect("an output of the SDK");
        if self.no_minter && !minted.is_empty() {
            output.status_code = 59; // `VM_MINT_NOT_ALLOWED`
        }
        let mut money = account.money.clone();
        for mint in minted {
            *money.entry(mint.currency_id).or_default() += mint.amount;
        }
        // V4: AVM commits nothing of a call whose messages the account cannot pay.
        let left = pay(money, &output);
        if output.status_code == 0 && left.is_none() {
            output.status_code = 56;
        }
        let mut answer = (output.callback_result_body.clone(), Vec::new());
        if output.status_code == 0 {
            account.money = left.unwrap();
            account.state = testing::applied(&account.state, &output);
            for (index, intent) in output.outbound_intents.iter().enumerate() {
                let mut requests = output.callback_intents.iter();
                let request = requests.find(|c| c.outbound_index as usize == index);
                let mut reads = output.outbound_event_reads.iter();
                let reads = reads.find(|r| r.outbound_index as usize == index);
                self.queue.push_back(Message {
                    from: Caller::Internal(m.to),
                    to: intent.destination,
                    method: intent.method_id,
                    body: intent.body.clone(),
                    value: intent
                        .extra
                        .iter()
                        .map(|extra| (extra.currency_id, extra.amount))
                        .collect(),
                    nonce: 0,
                    request: request.map(|c| c.handler_method_id),
                    callback: None,
                    reads: reads.map_or(Vec::new(), |r| r.reads.clone()),
                });
            }
            for event in output.event_intents {
                self.record(to, event, m.request);
            }
        } else if m.request.is_some() {
            for (currency, amount) in &m.value {
                *account.money.get_mut(currency).unwrap() -= amount;
            }
            answer = (Vec::new(), std::mem::take(&mut m.value));
        }
        if let (Some(handler), Caller::Internal(from)) = (m.request, m.from) {
            self.queue.push_back(Message {
                from: Caller::Internal(m.to),
                to: from,
                method: handler,
                body: answer.0,
                value: answer.1,
                nonce: 0,
                request: None,
                callback: Some(CallbackHeader {
                    cause_msg_hash: [9; 32],
                    cause_address: from,
                    status_code: output.status_code,
                }),
                reads: Vec::new(),
            });
        }
    }

    /// Declares the internal event reads of a message and adds the newest event of each ring,
    /// in the layout of `common::testing::call_with_events`.
    fn declare(
        &self,
        raw: &mut Vec<u8>,
        reads: &[InternalEventReadRequest],
        call: &testing::Call,
        state: usize,
    ) {
        let (mut requests, mut replies) = (Vec::new(), Vec::new());
        (reads.len() as u32).encode(&mut requests);
        (reads.len() as u32).encode(&mut replies);
        for (index, read) in reads.iter().enumerate() {
            Address(full(read.source)).encode(&mut requests);
            read.event_class.encode(&mut requests);
            let event = self.rings.get(&(full(read.source), read.event_class));
            (index as u16).encode(&mut replies);
            u16::from(event.is_some()).encode(&mut replies);
            let Some(event) = event else { continue };
            replies.extend([0; 48]);
            event.event_class.encode(&mut replies);
            (event.event_name.len() as u16).encode(&mut replies);
            (event.topics.len() as u16).encode(&mut replies);
            (event.fields_binary.len() as u32).encode(&mut replies);
            replies.extend(event.event_name.as_bytes());
            for topic in &event.topics {
                (topic.len() as u16).encode(&mut replies);
                replies.extend(topic);
            }
            replies.extend(&event.fields_binary);
        }
        let length_at = 260 + 2 + 20 * call.balance.len() + 4 + state;
        let message_at = length_at + 4;
        let len = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
        raw[length_at..message_at].copy_from_slice(&(len + requests.len() as u32).to_le_bytes());
        raw[message_at + 1] |= 8;
        raw.splice(message_at + 176..message_at + 176, requests);
        raw.truncate(raw.len() - 4);
        (replies.len() as u32).encode(raw);
        raw.extend(replies);
    }

    fn log(&mut self, source: [u8; 64], name: &str, data: Value, handler: Option<u64>) {
        let event = Event {
            id: (self.log.len() as u64).to_be_bytes().to_vec(),
            source,
            name: name.into(),
            data,
            block_time: self.time.into(),
        };
        self.log.push((event, handler));
    }

    fn record(&mut self, source: [u8; 64], event: EventIntent, handler: Option<u64>) {
        let fields = decode_event_fields(&event.fields_binary).unwrap();
        let data = fields.into_iter().map(|field| {
            let value = match field.value {
                EventValue::U64(value) => json!(value),
                EventValue::U128(value) => json!(value.to_string()),
                EventValue::Data(value) => json!(hex::encode(value)),
                EventValue::Address(value) => json!(hex::encode(full(value))),
                other => panic!("{other:?}"),
            };
            (field.name, value)
        });
        self.log(
            source,
            &event.event_name,
            Value::Object(data.collect()),
            handler,
        );
        if event.kind == EventKind::Internal {
            self.rings.insert((source, event.event_class), event);
        }
    }
}

impl Net {
    /// The market of the tests, with every contract that the mining calls reach, and the wallet
    /// of `wallet_key()` created in the migration mode.
    fn new() -> Arc<Self> {
        let mut ids = testing::ids();
        ids.packages.boosts = wallet::boosts_code().package_id;
        let market = k1::shared(&testing::DAPP, &ids);
        let multisig = Caller::Internal(native(k1::multisig(&market)));
        let packages = ids.packages;
        let mut ledger = Ledger {
            time: snp::NOW as u32,
            height: 5_100,
            accounts: BTreeMap::new(),
            queue: VecDeque::new(),
            held: Vec::new(),
            log: Vec::new(),
            given: 0,
            rings: BTreeMap::new(),
            nonce: 0,
            no_minter: false,
        };
        let key = wallet_key();
        let init = k1::shared_init(&market);
        for (code, from, to, method, package, salt) in [
            (
                Code::Root,
                multisig,
                k1::mining_root(&market),
                0,
                packages.mining_root,
                k1::MINING_ROOT_SALT,
            ),
            (
                Code::Catalog,
                multisig,
                k1::mamaboard_catalog(&market),
                0,
                packages.mamaboard_catalog,
                k1::CATALOG_SALT,
            ),
            (
                Code::Book,
                Caller::External([1; 32]),
                k1::book(&market, &model_hash(), 0),
                0,
                packages.book,
                &k1::book_salt(&model_hash(), 0),
            ),
            (
                Code::Wallet,
                Caller::External(key),
                k1::wallet(&market, &key),
                k1::wallet_deploy_method(true),
                packages.wallet,
                &key,
            ),
        ] {
            let account = Account {
                code,
                money: BTreeMap::from([(SHELL_CURRENCY_ID, 5_000 * SHELL)]),
                state: Vec::new(),
            };
            ledger.accounts.insert(to.0, account);
            let mut message = Message {
                from,
                to: native(to),
                method,
                body: testing::envelope(package, market.gosh, salt, &init),
                value: Vec::new(),
                nonce: 1,
                request: None,
                callback: None,
                reads: Vec::new(),
            };
            ledger.execute(&mut message, true);
            while ledger.step() {}
        }
        Arc::new(Self {
            market,
            ledger: Mutex::new(ledger),
            news: tokio::sync::Notify::new(),
            expires: false.into(),
            lost: false.into(),
            runs: false.into(),
            stopped: false.into(),
            behind: Mutex::default(),
            reads: Default::default(),
        })
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap()
    }

    /// A message of the GOSH multisig to the mining root.
    fn govern(&self, method: u64, body: Vec<u8>) {
        let (from, to) = (k1::multisig(&self.market), k1::mining_root(&self.market));
        let from = Caller::Internal(native(from));
        self.ledger().message(from, to, method, body, 0);
        self.news.notify_one();
    }

    /// Moves the chain by blocks and seconds once the queue is empty.
    async fn advance(&self, blocks: u32, seconds: u32) {
        self.news.notify_one();
        while !self.ledger().queue.is_empty() {
            tokio::task::yield_now().await;
        }
        let mut ledger = self.ledger();
        ledger.height += blocks;
        ledger.time += seconds;
        drop(ledger);
        self.news.notify_one();
    }

    fn wallet(&self) -> Address {
        k1::wallet(&self.market, &wallet_key())
    }

    fn boosts(&self) -> Address {
        k1::boosts(&self.market, &self.wallet())
    }

    fn money(&self, account: Address, currency: u32) -> u128 {
        let ledger = self.ledger();
        let money = &ledger.accounts[&account.0].money;
        money.get(&currency).copied().unwrap_or(0)
    }

    fn fund(&self, account: Address, currency: u32, amount: u128) {
        let mut ledger = self.ledger();
        let money = &mut ledger.accounts.get_mut(&account.0).unwrap().money;
        *money.entry(currency).or_default() += amount;
    }

    /// Reads of the chain that bring nothing new.
    async fn views(&self, count: usize) {
        for _ in 0..count {
            self.news.notify_one();
            tokio::task::yield_now().await;
        }
    }

    fn events(&self, name: &str) -> Vec<Value> {
        let ledger = self.ledger();
        let of = ledger.log.iter().filter(|(event, _)| event.name == name);
        of.map(|(event, _)| event.data.clone()).collect()
    }
}

fn model_hash() -> [u8; 32] {
    Sha256::digest(MODEL).into()
}

#[async_trait]
impl Chain for Net {
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        wallet.try_into().map_err(|_| "a 32-byte key".into())
    }
    fn wallet_address(&self, key: &[u8; 32]) -> Option<[u8; 64]> {
        Some(k1::wallet(&self.market, key).0)
    }
    fn book_address(&self, model: &str) -> Option<[u8; 64]> {
        assert_eq!(model, MODEL);
        Some(k1::book(&self.market, &model_hash(), 0).0)
    }
    fn market(&self) -> Option<Shared> {
        Some(self.market)
    }
    async fn native_account(&self, account: [u8; 64]) -> Result<Option<NativeAccount>, String> {
        if account == self.boosts().0 {
            if let Some(state) = self.behind.lock().unwrap().pop_front() {
                return Ok(Some(state));
            }
        }
        let ledger = self.ledger();
        // From after the second of the newest event.
        let time_ms = (u64::from(ledger.time) + 1) * 1000 + self.reads.fetch_add(1, SeqCst);
        Ok(ledger.accounts.get(&account).map(|account| {
            let money = |currency| account.money.get(&currency).copied().unwrap_or(0);
            NativeAccount {
                shell: money(SHELL_CURRENCY_ID),
                nackl: money(NACKL_CURRENCY_ID),
                data: account.state.clone(),
                time_ms,
            }
        }))
    }
    async fn account_events(
        &self,
        account: [u8; 64],
        name: &str,
        from: u64,
        nonce: Option<u64>,
    ) -> Result<Vec<Event>, String> {
        let ledger = self.ledger();
        let of = |(event, handler): &&(Event, Option<u64>)| {
            let own = nonce.is_none() || *handler == nonce;
            own && event.source == account && event.name == name && event.block_time >= from
        };
        let events = ledger.log.iter().filter(of);
        Ok(events.map(|(event, _)| event.clone()).collect())
    }
    async fn block_seq_no(&self) -> Result<u64, String> {
        Ok(self.ledger().height.into())
    }
    /// One message runs per read, and the client sees each; without one a read waits for `news`.
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        tokio::task::yield_now().await;
        let idle = {
            let ledger = self.ledger();
            ledger.given > 0 && (self.stopped.load(SeqCst) || ledger.next().is_none())
        };
        if idle {
            self.news.notified().await;
        }
        let mut ledger = self.ledger();
        if !self.stopped.load(SeqCst) {
            ledger.step();
        }
        let end = ledger.log.len();
        let given = std::mem::replace(&mut ledger.given, end);
        let events = ledger.log[given..].iter().map(|(event, _)| event);
        Ok(ChainUpdate {
            events: events.cloned().collect(),
            block_time_ms: u64::from(ledger.time) * 1000,
        })
    }
    async fn lookup_deal(&self, _: [u8; 64]) -> Result<ChainUpdate, String> {
        Err("unused".into())
    }
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        if self.lost.swap(false, SeqCst) {
            return Err(tee_seller::SendError::unknown());
        }
        // The network adapters send the same bytes; the FUEL reserve is the network's.
        if self.expires.swap(false, SeqCst) {
            return Err(tee_seller::SendError::Unknown {
                message_hash: Some("hash".into()),
                node: Some("node".into()),
            });
        }
        let runs = self.runs.swap(false, SeqCst);
        if runs {
            let later = json!({"nonce": nonce + 1});
            self.ledger()
                .log(self.wallet().0, "tee.wallet.sent", later, None);
            self.news.notify_one();
            let end = self.ledger().log.len();
            while self.ledger().given < end {
                tokio::task::yield_now().await;
            }
        }
        let body = call.send_body(100_000).unwrap();
        let from = Caller::External(wallet.try_into().unwrap());
        let mut ledger = self.ledger();
        ledger.message(from, self.wallet(), method::WALLET_SEND, body, 0);
        ledger.queue.back_mut().unwrap().nonce = nonce;
        ledger.queue.back_mut().unwrap().value.clear();
        drop(ledger);
        self.news.notify_one();
        if runs {
            return Ok(());
        }
        // As the network: that a node took the message does not say how it ran.
        Err(tee_seller::SendError::Unknown {
            message_hash: Some("taken".into()),
            node: Some("node".into()),
        })
    }
    async fn message_status(&self, node: &str, hash: &str) -> Option<String> {
        assert_eq!(node, "node");
        (hash == "hash").then(|| "MESSAGE_EXPIRED".into())
    }
}

async fn client(net: &Arc<Net>) -> SellerClient {
    let owner = SigningKey::generate(&mut OsRng);
    let mut config = config(&owner, json!({MODEL: {ENDPOINT: pair([1, 1, 1], 1)}}));
    config.seller.wallet = net.wallet().0;
    let miner = Arc::new(Miner::new());
    SellerClient::connect(config, net.clone(), Arc::new(Synthetic), miner)
        .await
        .unwrap()
}

/// A new client of the wallet a second later; it reads the chain from its start.
async fn restarted(net: &Arc<Net>, old: SellerClient) -> SellerClient {
    drop(old);
    net.ledger().given = 0;
    net.ledger().time += 1;
    client(net).await
}

/// The answer of a call that must return.
async fn answer<T>(call: impl std::future::Future<Output = T>) -> T {
    let wait = std::time::Duration::from_secs(20);
    let answer = tokio::time::timeout(wait, call).await;
    answer.expect("the call returns")
}

/// Drops `call` once the chain ran `steps` messages and the next one waits. No block runs after
/// that.
async fn cut<T: std::fmt::Debug>(
    net: &Net,
    steps: usize,
    call: impl std::future::Future<Output = T>,
) {
    net.stopped.store(true, SeqCst);
    let chain = async {
        for ran in 0..=steps {
            while net.ledger().queue.is_empty() {
                tokio::task::yield_now().await;
            }
            if ran < steps {
                net.ledger().step();
                net.news.notify_one();
            }
        }
    };
    tokio::select! {
        answer = call => panic!("no cut after {steps} messages: {answer:?}"),
        () = chain => {}
    }
}

/// The record of the migration service for `nackl` of the wallet.
fn record(net: &Net, service: &SigningKey, nackl: u128) -> Vec<u8> {
    use tee_market_api::migration::*;
    let account = TvmAccount {
        workchain: 0,
        account_id: [1; 32],
    };
    let mut record = SignedBoostsMigration {
        wallet_key: wallet_key(),
        wallet_package_id: net.market.ids.packages.wallet,
        wallet_init_hash: common::crypto::blake3(&k1::shared_init(&net.market)),
        data: BoostsMigrationData {
            source_network: [2; 32],
            multifactor: account,
            popit_game: account,
            tvm_boost: account,
            source_state: [3; 32],
            database_revision: [4; 32],
            bridge_reference: [5; 32],
            level: 0,
            boost_count: 1_000_000_000,
            required_nackl: nackl,
        },
        signature: [0; 64],
    };
    let bytes = record.signing_bytes(k1::mining_root(&net.market), net.wallet(), net.boosts());
    record.signature = service.sign(&bytes).to_bytes();
    record.to_bytes()
}

/// The NACKL `nackl` of the wallet locked by the migration, all through the SDK.
async fn migrate(net: &Net, client: &SellerClient, nackl: u128) {
    assert_eq!(
        client.mining().await.unwrap().migration,
        Some(Migration::AwaitingKey)
    );
    assert!(matches!(
        client.check_migration_key().await,
        Err(Error::Unavailable(_))
    ));
    let service = SigningKey::generate(&mut OsRng);
    let key = service.verifying_key().to_bytes();
    net.govern(method::ROOT_SET_BOOST_PUBLIC_KEY, k1::abi_bytes(&key));
    net.advance(0, 0).await;
    client.check_migration_key().await.unwrap();
    assert_eq!(
        client.mining().await.unwrap().migration,
        Some(Migration::AwaitingRecord)
    );
    net.fund(net.wallet(), NACKL_CURRENCY_ID, nackl);
    // A part before the record, the rest after it.
    assert!(!client.fund_migration(NACKL).await.unwrap());
    let record = record(net, &service, nackl);
    assert!(!client.submit_migration_record(&record).await.unwrap());
    let mining = client.mining().await.unwrap();
    assert!(matches!(
        mining.migration,
        Some(Migration::AwaitingNackl(_))
    ));
    assert_eq!((mining.locked, mining.boosts_nackl), (0, NACKL));
    assert!(client.fund_migration(nackl - NACKL).await.unwrap());
}

/// The NACKL vote §§3-5 and B §5: a seller admits its provider, and only then its work counts.
#[tokio::test]
async fn a_vote_admits_the_provider_and_its_work_earns_nackl() {
    let net = Net::new();
    let client = client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;

    let before = client.mining().await.unwrap();
    assert_eq!((before.locked, before.wallet_nackl), (100 * NACKL, 0));
    assert_eq!(
        before.endpoints,
        BTreeMap::from([(ENDPOINT.to_owned(), false)])
    );
    assert!(!before.code_listed && !before.rewards_set);
    assert_eq!(client.mining_providers().await.unwrap(), []);
    assert_eq!(client.proposals().await.unwrap(), []);

    // What the root would refuse costs nothing.
    let shell = net.money(net.wallet(), SHELL_CURRENCY_ID);
    for (endpoint, admit) in [(ENDPOINT, false), ("http://a.example", true)] {
        let refused = client.propose(endpoint, admit, NACKL).await;
        assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
    }
    assert_eq!(net.money(net.wallet(), SHELL_CURRENCY_ID), shell);

    let id = client.propose(ENDPOINT, true, 40 * NACKL).await.unwrap();
    let spent = shell - net.money(net.wallet(), SHELL_CURRENCY_ID);
    assert!(
        (PROPOSAL_CREATION_FEE..PROPOSAL_CREATION_FEE + SHELL).contains(&spent),
        "{spent}"
    );
    client.vote(id, true, 10 * NACKL).await.unwrap();
    client.vote(id, false, 5 * NACKL).await.unwrap();
    let open = client.proposals().await.unwrap();
    let expected = MiningProposal {
        id,
        endpoint: ENDPOINT.into(),
        admit: true,
        closes_at: snp::NOW + u64::from(VOTE_PERIOD_S),
        yes: 50 * NACKL,
        no: 5 * NACKL,
        accepted: None,
    };
    assert_eq!(open, [expected]);
    let voting = client.mining().await.unwrap();
    assert_eq!(
        (voting.locked, voting.votes),
        (45 * NACKL, BTreeMap::from([(id, 55 * NACKL)]))
    );

    // A vote on another provider while the first is open: its own number, votes and result.
    let lost = client.propose(OTHER, true, NACKL).await.unwrap();
    assert_ne!(lost, id);
    client.vote(lost, false, 2 * NACKL).await.unwrap();

    // Before the end: no result, no votes back.
    let early = client.finalize_vote(id).await;
    assert!(
        matches!(&early, Err(Error::Refused(text)) if text.contains("1005")),
        "{early:?}"
    );
    let early = client.reclaim_votes(id).await;
    assert!(matches!(early, Err(Error::Unavailable(_))), "{early:?}");

    net.advance(1_000, VOTE_PERIOD_S).await;
    assert!(client.finalize_vote(id).await.unwrap());
    assert!(!client.finalize_vote(lost).await.unwrap());
    // The results are there: no second payment.
    let shell = net.money(net.wallet(), SHELL_CURRENCY_ID);
    assert!(client.finalize_vote(id).await.unwrap());
    assert!(!client.finalize_vote(lost).await.unwrap());
    assert_eq!(net.money(net.wallet(), SHELL_CURRENCY_ID), shell);
    assert_eq!(client.reclaim_votes(id).await.unwrap(), 55 * NACKL);
    assert_eq!(client.mining().await.unwrap().locked, 97 * NACKL);
    assert_eq!(client.reclaim_votes(lost).await.unwrap(), 3 * NACKL);
    let decided = client.proposals().await.unwrap();
    let of = |p: &MiningProposal| (p.id, p.endpoint.clone(), p.yes, p.no, p.accepted);
    assert_eq!(
        decided.iter().map(of).collect::<Vec<_>>(),
        [
            (id, ENDPOINT.into(), 50 * NACKL, 5 * NACKL, Some(true)),
            (lost, OTHER.into(), NACKL, 2 * NACKL, Some(false)),
        ]
    );

    // The admission counts from the next epoch.
    let mut listed = MiningProvider {
        endpoint: ENDPOINT.into(),
        from_epoch: 7_000,
        until_epoch: None,
    };
    assert_eq!(client.mining_providers().await.unwrap(), [listed.clone()]);
    assert!(!client.mining().await.unwrap().endpoints[ENDPOINT]);
    net.advance(1_000, 0).await;
    let after = client.mining().await.unwrap();
    assert!(after.endpoints[ENDPOINT]);
    assert_eq!((after.locked, after.votes), (100 * NACKL, BTreeMap::new()));
    client.sync_mining_providers(MODEL).await.unwrap();

    // The removal is a vote of its own, and the Book pays for the second change of the list too.
    let removal = client.propose(ENDPOINT, false, 50 * NACKL).await.unwrap();
    assert!(!client.proposals().await.unwrap()[2].admit);
    net.advance(1_000, VOTE_PERIOD_S).await;
    assert!(client.finalize_vote(removal).await.unwrap());
    listed.until_epoch = Some(9_000);
    assert_eq!(client.mining_providers().await.unwrap(), [listed]);
    let shell = net.money(net.wallet(), SHELL_CURRENCY_ID);
    client.sync_mining_providers(MODEL).await.unwrap();
    assert!(net.money(net.wallet(), SHELL_CURRENCY_ID) < shell);
    assert!(client.mining().await.unwrap().endpoints[ENDPOINT]);
    net.advance(1_000, 0).await;
    assert!(!client.mining().await.unwrap().endpoints[ENDPOINT]);
    let again = client.propose(ENDPOINT, false, NACKL).await;
    assert!(matches!(again, Err(Error::Invalid(_))), "{again:?}");
    // The closed votes on it do not hold a new one.
    let again = client.propose(ENDPOINT, true, 40 * NACKL).await.unwrap();
    assert!(![id, lost, removal].contains(&again));
    // Admitted again, it is on the list again.
    net.advance(1_000, VOTE_PERIOD_S).await;
    assert!(client.finalize_vote(again).await.unwrap());
    let listed = client.propose(ENDPOINT, true, NACKL).await;
    assert!(matches!(listed, Err(Error::Invalid(_))), "{listed:?}");
}

/// The NACKL vote §4: an earlier vote that a time limit cut off at any message never answers for a
/// later one, and a read that goes back in time refuses nothing.
#[tokio::test]
async fn a_vote_answers_only_for_itself() {
    let net = Net::new();
    let client = client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;
    let id = client.propose(ENDPOINT, true, NACKL).await.unwrap();
    for steps in 0..8 {
        cut(&net, steps, client.vote(id, true, NACKL)).await;
        net.views(50).await;
        let blocks = async {
            tokio::task::yield_now().await;
            net.stopped.store(false, SeqCst);
            net.news.notify_one();
        };
        // More than the lock: Boosts refuses it.
        let refused = client.vote(id, true, 1_000 * NACKL);
        let (refused, ()) = answer(async { tokio::join!(refused, blocks) }).await;
        assert!(
            matches!(refused, Err(Error::Refused(_) | Error::Unresolved(_))),
            "after {steps} messages: {refused:?}"
        );
        net.advance(0, 0).await;
    }

    // The proposal is slow, so the earlier vote has no answer when the later one is due.
    let hold_proposals = || {
        let mut ledger = net.ledger();
        let proposals = ledger.accounts.iter().filter(|(_, a)| a.code == Code::Vote);
        ledger.held = proposals.map(|(address, _)| *address).collect();
    };
    hold_proposals();
    cut(&net, 5, client.vote(id, true, NACKL)).await;
    net.views(50).await;
    net.stopped.store(false, SeqCst);
    let later = answer(client.vote(id, true, 1_000 * NACKL)).await;
    assert!(
        matches!(&later, Err(Error::Unresolved(text)) if text.contains("a vote")),
        "{later:?}"
    );
    net.ledger().held.clear();
    net.advance(0, 0).await;

    let votes = client.mining().await.unwrap().votes[&id];
    let behind = net.native_account(net.boosts().0).await.unwrap().unwrap();
    hold_proposals();
    let blocks = async {
        let votes = |m: &Message| m.method == method::BOOSTS_VOTE;
        while !net.ledger().queue.iter().any(votes) {
            tokio::task::yield_now().await;
        }
        // The client read the state before the vote, and Boosts did not get the vote yet.
        let unsent = net.native_account(net.boosts().0).await.unwrap().unwrap();
        while net.ledger().next().is_some() || net.ledger().queue.is_empty() {
            tokio::task::yield_now().await;
        }
        // The client saw the vote on its way.
        net.views(20).await;
        net.behind.lock().unwrap().extend([behind, unsent]);
        net.views(20).await;
        net.ledger().held.clear();
        net.news.notify_one();
    };
    let vote = client.vote(id, true, NACKL);
    let (vote, ()) = answer(async { tokio::join!(vote, blocks) }).await;
    assert_eq!(vote, Ok(()));
    assert_eq!(client.mining().await.unwrap().votes[&id], votes + NACKL);

    // The proposal refuses a vote that reaches it after its end. The client reads the record of that
    // in Boosts, or Boosts changed again and only the vote that it saw on its way is gone.
    net.fund(net.wallet(), SHELL_CURRENCY_ID, 2 * PROPOSAL_CREATION_FEE);
    for recorded in [true, false] {
        let late = format!("https://late-{recorded}.example/v1");
        let id = client.propose(&late, true, NACKL).await.unwrap();
        hold_proposals();
        let blocks = async {
            while net.ledger().next().is_some() || net.ledger().queue.is_empty() {
                tokio::task::yield_now().await;
            }
            net.views(20).await;
            let mut ledger = net.ledger();
            ledger.held.clear();
            ledger.time += VOTE_PERIOD_S;
            while ledger.step() {}
            if !recorded {
                deliver(&net, &mut ledger, SHELL);
                while ledger.step() {}
            }
            drop(ledger);
            net.news.notify_one();
        };
        let late = client.vote(id, true, NACKL);
        let (late, ()) = answer(async { tokio::join!(late, blocks) }).await;
        assert!(
            matches!(late, Err(Error::Refused(_))),
            "{recorded}: {late:?}"
        );
    }
}

/// The NACKL vote §3: a repeat of a proposal, after a cancelled call or a restart at any message or
/// at the same time, pays the fee once and names the open proposal.
#[tokio::test]
async fn a_repeated_proposal_pays_once() {
    let net = Net::new();
    let mut client = client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;
    net.fund(net.wallet(), SHELL_CURRENCY_ID, 20 * PROPOSAL_CREATION_FEE);
    let shell = || net.money(net.wallet(), SHELL_CURRENCY_ID);
    let paid_once = |before: u128| {
        let spent = before - shell();
        assert_eq!(spent / PROPOSAL_CREATION_FEE, 1, "{spent}");
    };
    // Up to the ninth message the call has no answer.
    for (steps, restart) in (0..9).flat_map(|steps| [(steps, false), (steps, true)]) {
        let endpoint = format!("https://p{steps}-{restart}.example/v1");
        let before = shell();
        cut(&net, steps, client.propose(&endpoint, true, NACKL)).await;
        if restart {
            client = restarted(&net, client).await;
        }
        // The blocks run on only once the repeat waits.
        let blocks = async {
            tokio::task::yield_now().await;
            net.stopped.store(false, SeqCst);
            net.news.notify_one();
        };
        let repeat = client.propose(&endpoint, true, NACKL);
        let (mut repeat, ()) = answer(async { tokio::join!(repeat, blocks) }).await;
        // The first has no answer yet, or its vote account is not deployed yet.
        while matches!(repeat, Err(Error::Unresolved(_) | Error::Unavailable(_))) {
            net.advance(0, 0).await;
            repeat = answer(client.propose(&endpoint, true, NACKL)).await;
        }
        net.advance(0, 0).await;
        let mut open = client.proposals().await.unwrap();
        open.retain(|p| p.endpoint == endpoint);
        assert_eq!(open.len(), 1, "after {steps} messages, restart {restart}");
        match repeat {
            Ok(id) => assert_eq!(id, open[0].id),
            Err(Error::Invalid(text)) => {
                assert!(
                    text.contains(&format!("proposal {} ", open[0].id)),
                    "{text}"
                )
            }
            other => panic!("{other:?}"),
        }
        paid_once(before);
    }

    // The root takes its time: until it answered, no second proposal goes out.
    let before = shell();
    cut(&net, 5, client.propose(OTHER, true, NACKL)).await;
    let to_root = {
        let queue = &mut net.ledger().queue;
        let root = k1::mining_root(&net.market);
        let place = queue.iter().position(|message| full(message.to) == root.0);
        queue.remove(place.unwrap()).unwrap()
    };
    client = restarted(&net, client).await;
    net.stopped.store(false, SeqCst);
    let early = answer(client.propose(OTHER, true, NACKL)).await;
    assert!(
        matches!(&early, Err(Error::Unresolved(text)) if text.contains("a proposal")),
        "{early:?}"
    );
    net.ledger().queue.push_back(to_root);
    net.advance(0, 0).await;
    let open = client.propose(OTHER, true, NACKL).await;
    assert!(matches!(open, Err(Error::Invalid(_))), "{open:?}");
    paid_once(before);

    // The wallet ran the first proposal, which is still on its way to Boosts, and the root is slow.
    // A check that is too early, is lost or reads a node that is behind pays nothing.
    for check in ["early", "lost", "behind"] {
        let endpoint = format!("https://{check}.example/v1");
        let before = shell();
        let mut behind = net.native_account(net.boosts().0).await.unwrap().unwrap();
        cut(&net, 4, client.propose(&endpoint, true, NACKL)).await;
        client = restarted(&net, client).await;
        let root = k1::mining_root(&net.market).0;
        match check {
            "early" => net.ledger().held = vec![root, net.boosts().0],
            "lost" => {
                net.ledger().held = vec![root];
                net.expires.store(true, SeqCst);
            }
            _ => {
                net.ledger().held = vec![root];
                // Still in the second of the refusal.
                behind.time_ms = u64::from(net.ledger().time) * 1000 + 999;
                net.behind.lock().unwrap().push_back(behind);
            }
        }
        net.stopped.store(false, SeqCst);
        let views = async {
            net.views(100).await;
            net.ledger().held = vec![root];
            net.views(usize::MAX).await;
        };
        let repeat = answer(async {
            tokio::select! {
                repeat = client.propose(&endpoint, true, NACKL) => repeat,
                () = views => unreachable!(),
            }
        });
        match repeat.await {
            Err(Error::Refused(text)) if check == "lost" => assert_eq!(text, "MESSAGE_EXPIRED"),
            Err(Error::Unresolved(text)) if check != "lost" => {
                assert!(text.contains("a proposal"), "{check}: {text}")
            }
            other => panic!("{check}: {other:?}"),
        }
        net.ledger().held.clear();
        net.advance(0, 0).await;
        let mut open = client.proposals().await.unwrap();
        open.retain(|p| p.endpoint == endpoint);
        assert_eq!(open.len(), 1, "{check}");
        paid_once(before);
    }

    let before = shell();
    let both = answer(async {
        tokio::join!(
            client.propose(ENDPOINT, true, NACKL),
            client.propose(ENDPOINT, true, NACKL)
        )
    });
    let (first, second) = both.await;
    let id = first.unwrap();
    assert!(
        matches!(&second, Err(Error::Invalid(text)) if text.contains(&format!("proposal {id} "))),
        "{second:?}"
    );
    paid_once(before);
    // Boosts holds the vote before the event of its proposal can be read.
    let rename = |from: &str, to: &str| {
        for (event, _) in &mut net.ledger().log {
            if event.name == from {
                event.name = to.into();
            }
        }
    };
    rename("tee.mining_root.proposal", "late");
    let early = client.propose(ENDPOINT, true, NACKL).await;
    assert!(matches!(early, Err(Error::Unresolved(_))), "{early:?}");
    rename("late", "tee.mining_root.proposal");
    paid_once(before);
    client.vote(id, true, 20 * NACKL).await.unwrap();

    // Two closings of one vote and two reads of one list are one send each.
    net.advance(1_000, VOTE_PERIOD_S).await;
    let sent = net.events("tee.wallet.sent").len();
    let both = answer(async { tokio::join!(client.finalize_vote(id), client.finalize_vote(id)) });
    assert_eq!(both.await, (Ok(true), Ok(true)));
    assert_eq!(net.events("tee.wallet.sent").len(), sent + 1);
    let both = answer(async {
        tokio::join!(
            client.sync_mining_providers(MODEL),
            client.sync_mining_providers(MODEL)
        )
    });
    assert_eq!(both.await, (Ok(()), Ok(())));
    assert_eq!(net.events("tee.wallet.sent").len(), sent + 2);
}

/// B §5: the wallet forwards the work of a paid deal to its Boosts.
fn deliver(net: &Net, ledger: &mut Ledger, amount: u128) {
    let paid = BoostsPaidArgs {
        stream: Address([6; 64]),
        model_hash: model_hash(),
        wallet_key: wallet_key(),
        totals: EpochTotals {
            epoch: 0,
            input: 1,
            cached: 0,
            output: 1,
            amount,
            commission: 0,
            paid_n: 1,
            refused_n: 0,
        },
        provider_id: Sha256::digest(ENDPOINT).into(),
    };
    let (from, to) = (Caller::Internal(native(net.wallet())), net.boosts());
    ledger.message(from, to, method::BOOSTS_PAID, paid.to_body(), SHELL);
}

async fn work(net: &Net, amount: u128) {
    deliver(net, &mut net.ledger(), amount);
    net.advance(0, 0).await;
}

/// B §§3-5: paid work counts once every condition holds; its reward, the levels and the return of
/// the lock are one call each.
#[tokio::test]
async fn counted_work_is_claimed_and_the_lock_buys_levels_and_returns() {
    let net = Net::new();
    let client = client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;

    // Unlisted code and provider: the work earns nothing and a claim sends nothing.
    work(&net, SHELL).await;
    assert_eq!(net.events("tee.mining_root.outdated").len(), 1);
    net.govern(method::ROOT_SET_BOOSTS_CODES, vec![CODE].to_body());
    let reward = RewardConfig {
        reward_adjustment: 1_000_000_000_000,
        ..RewardConfig::genesis(snp::NOW as u32)
    };
    net.govern(method::ROOT_SET_PARAMS, reward.to_body());
    let id = client.propose(ENDPOINT, true, 100 * NACKL).await.unwrap();
    net.advance(1_000, VOTE_PERIOD_S).await;
    assert!(client.finalize_vote(id).await.unwrap());
    assert_eq!(client.claim_reward().await.unwrap(), 0);
    client.reclaim_votes(id).await.unwrap();

    net.advance(1_000, 1_000).await;
    let ready = client.mining().await.unwrap();
    assert!(ready.code_listed && ready.rewards_set && ready.endpoints[ENDPOINT]);
    work(&net, SHELL).await;
    assert_eq!(net.events("tee.mining_root.tap").len(), 1);
    assert_eq!(client.mining().await.unwrap().claimable, 0);
    net.advance(2_000, 2_000).await;
    // A refused claim is an error, and the reward of its epoch is lost.
    assert!(client.mining().await.unwrap().claimable > 0);
    net.ledger().no_minter = true;
    let refused = answer(client.claim_reward()).await;
    assert!(
        matches!(&refused, Err(Error::Refused(text)) if text.contains("59")),
        "{refused:?}"
    );
    net.ledger().no_minter = false;
    assert_eq!(client.mining().await.unwrap().claimable, 0);

    // Two epochs in one claim. A refusal before it, the reward of another seller and the reward of
    // another epoch are not its answer.
    let epoch = u64::from(net.ledger().height) / 1_000 * 1_000;
    work(&net, SHELL).await;
    net.advance(1_000, 1_000).await;
    work(&net, 2 * SHELL).await;
    net.advance(2_000, 2_000).await;
    let due = client.mining().await.unwrap();
    let (root, boosts) = (k1::mining_root(&net.market), net.boosts());
    let failed = json!({"nonce": 1, "status": 1005});
    net.ledger().log(boosts.0, "tee.call.failed", failed, None);
    for (of, epoch) in [(net.wallet(), epoch), (boosts, epoch - 5_000)] {
        let paid = json!({"boosts": hex::encode(of.0), "epoch": epoch, "amount": "7"});
        net.ledger().log(root.0, "tee.mining_root.paid", paid, None);
    }
    let boosts_shell = net.money(boosts, SHELL_CURRENCY_ID);
    assert_eq!(answer(client.claim_reward()).await.unwrap(), due.claimable);
    // The attached SHELL covers the claim.
    net.advance(0, 0).await;
    assert!(net.money(net.boosts(), SHELL_CURRENCY_ID) >= boosts_shell);
    let claimed = client.mining().await.unwrap();
    assert_eq!(
        (claimed.claimable, claimed.locked),
        (0, 100 * NACKL + due.claimable)
    );

    // Levels for the shown price only.
    let refused = client.buy_levels(1, 0).await;
    assert!(
        matches!(&refused, Err(Error::Invalid(text)) if text.contains("price")),
        "{refused:?}"
    );
    let levels = client.buy_levels(2, claimed.boosts).await.unwrap();
    assert_eq!((levels.before, levels.after), (0, 2));
    assert_eq!(levels.boosts, claimed.boosts - levels.price);
    assert_eq!(client.mining().await.unwrap().level, 2);
    // No call crosses level 72.
    let crossing = client.buy_levels(71, u128::MAX).await;
    assert!(matches!(crossing, Err(Error::Invalid(_))), "{crossing:?}");

    let returned = client.withdraw_nackl().await.unwrap();
    assert_eq!(returned, claimed.locked);
    net.advance(0, 0).await;
    let empty = client.mining().await.unwrap();
    assert_eq!(
        (empty.level, empty.locked, empty.wallet_nackl),
        (0, 0, returned)
    );

    // The Book reads the changed list once and is current after that.
    client.sync_mining_providers(MODEL).await.unwrap();
    let shell = net.money(net.wallet(), SHELL_CURRENCY_ID);
    client.sync_mining_providers(MODEL).await.unwrap();
    assert_eq!(net.money(net.wallet(), SHELL_CURRENCY_ID), shell);
    // A Book that missed a change or still reads the list is not. `[stale, reading]` of its
    // record of the list.
    let list = |changed: Option<[u8; 2]>| {
        use tee_market_api::book::{Header, RetainedBookRecord};
        let book = k1::book(&net.market, &model_hash(), 0).0;
        let mut ledger = net.ledger();
        let book = &mut ledger.accounts.get_mut(&book).unwrap().state;
        let header = Header::decode_control(&book[1..]).unwrap();
        let records = &mut book[1 + header.state_len().unwrap()..];
        let mut records = records.chunks_mut(RetainedBookRecord::LEN);
        let record = records.find(|record| record[0] == 14).unwrap();
        if let Some(changed) = changed {
            record[41..43].copy_from_slice(&changed);
        }
        [record[41], record[42]]
    };
    for not_current in [[1, 0], [0, 1]] {
        let shell = net.money(net.wallet(), SHELL_CURRENCY_ID);
        list(Some(not_current));
        client.sync_mining_providers(MODEL).await.unwrap();
        assert!(net.money(net.wallet(), SHELL_CURRENCY_ID) < shell);
        assert_eq!(list(None), [0, 0]);
    }
    // More than one page of 64 admissions.
    {
        let mut ledger = net.ledger();
        let root = &mut ledger.accounts.get_mut(&root.0).unwrap().state;
        let mut state = mining_root::State::from_bytes(root).unwrap();
        let listed = (0..64).map(|n| mining_root::vote::Listed {
            endpoint: [n; 32],
            admitted_epoch: 1_000,
            admitted_at: 1,
            removed: None,
        });
        state.votes.listed.extend(listed);
        *root = state.to_bytes();
    }
    answer(client.sync_mining_providers(MODEL)).await.unwrap();
    assert_eq!(list(None), [0, 0]);
}

/// B §5: Boosts claims by itself with the next paid deal. When that runs before the wallet's
/// `claim_reward`, its answer is the call's.
#[tokio::test]
async fn a_claim_that_boosts_sent_first_answers_the_call() {
    let net = Net::new();
    let client = client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;
    net.govern(method::ROOT_SET_BOOSTS_CODES, vec![CODE].to_body());
    let reward = RewardConfig {
        reward_adjustment: 1_000_000_000_000,
        ..RewardConfig::genesis(snp::NOW as u32)
    };
    net.govern(method::ROOT_SET_PARAMS, reward.to_body());
    let id = client.propose(ENDPOINT, true, 100 * NACKL).await.unwrap();
    net.advance(1_000, VOTE_PERIOD_S).await;
    assert!(client.finalize_vote(id).await.unwrap());
    client.reclaim_votes(id).await.unwrap();
    net.advance(1_000, 1_000).await;
    work(&net, SHELL).await;
    net.advance(2_000, 2_000).await;
    let due = client.mining().await.unwrap().claimable;

    net.stopped.store(true, SeqCst);
    let blocks = async {
        while net.ledger().queue.is_empty() {
            tokio::task::yield_now().await;
        }
        let mut ledger = net.ledger();
        let call = ledger.queue.pop_back().unwrap();
        deliver(&net, &mut ledger, SHELL);
        while ledger.step() {}
        ledger.time += 1;
        ledger.height += 1;
        ledger.queue.push_back(call);
        drop(ledger);
        net.stopped.store(false, SeqCst);
        net.news.notify_one();
    };
    let (claimed, ()) = answer(async { tokio::join!(client.claim_reward(), blocks) }).await;
    assert_eq!(claimed.unwrap(), due);
    assert!(due > 0);
}

/// P19: each refusal is an error with its reason and changes nothing; a call without an outcome
/// is not sent again.
#[tokio::test]
async fn a_refused_call_says_so_and_an_open_one_blocks_the_next() {
    let net = Net::new();
    let client = client(&net).await;
    // Boosts refuses it while the migration waits.
    let refused = client.withdraw_nackl().await;
    assert!(
        matches!(&refused, Err(Error::Refused(text)) if text.contains("1005")),
        "{refused:?}"
    );
    migrate(&net, &client, 100 * NACKL).await;
    let refused = client.cancel_migration().await;
    assert!(
        matches!(&refused, Err(Error::Refused(text)) if text.contains("1005")),
        "{refused:?}"
    );

    let id = client.propose(ENDPOINT, true, NACKL).await.unwrap();
    let refused = client.vote(id, true, 100 * NACKL).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    net.advance(1_000, VOTE_PERIOD_S).await;
    // The proposal refuses a late vote; Boosts keeps the NACKL.
    let refused = client.vote(id, true, NACKL).await;
    assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    assert_eq!(client.mining().await.unwrap().locked, 99 * NACKL);

    // The node dropped the message.
    net.expires.store(true, SeqCst);
    let dropped = client.withdraw_nackl().await;
    assert_eq!(dropped, Err(Error::Refused("MESSAGE_EXPIRED".into())));

    // The caller gave up on a call that the chain still runs.
    net.stopped.store(true, SeqCst);
    let wait = std::time::Duration::from_millis(20);
    let open = tokio::time::timeout(wait, client.withdraw_nackl()).await;
    assert!(open.is_err(), "{open:?}");
    // Another account with its nonce and another nonce of the wallet say nothing about it.
    let nonce = net.ledger().queue.back().unwrap().nonce;
    for (source, nonce) in [(net.boosts(), nonce), (net.wallet(), nonce - 1)] {
        for name in ["tee.wallet.sent", "tee.call.failed"] {
            let data = json!({"nonce": nonce, "status": 1005});
            net.ledger().log(source.0, name, data, None);
        }
    }
    net.news.notify_one();
    tokio::time::sleep(wait).await;
    let next = client.finalize_vote(id).await;
    assert!(matches!(next, Err(Error::Unresolved(_))), "{next:?}");
    net.stopped.store(false, SeqCst);
    net.advance(0, 0).await;
    assert_eq!(client.mining().await.unwrap().wallet_nackl, 99 * NACKL);
    assert!(client.finalize_vote(id).await.unwrap());
    assert_eq!(net.events("tee.boosts.withdrawn").len(), 1);
}

/// V4, W1, P19: a wallet that cannot pay a call, or refuses it itself, emits no event: such a call
/// is not sent, and one that is lost returns once the wallet ran a later send.
#[tokio::test]
async fn a_call_that_cannot_run_returns_and_holds_no_other() {
    let net = Net::new();
    let client = client(&net).await;
    net.fund(net.wallet(), NACKL_CURRENCY_ID, NACKL);
    let short = answer(client.fund_migration(2 * NACKL)).await;
    assert!(matches!(short, Err(Error::Unavailable(_))), "{short:?}");
    assert!(!answer(client.fund_migration(NACKL)).await.unwrap());
    answer(client.cancel_migration()).await.unwrap();

    let net = Net::new();
    let client = self::client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;
    let none = answer(client.propose(ENDPOINT, true, 0)).await;
    assert!(matches!(none, Err(Error::Invalid(_))), "{none:?}");
    // The fee and what it attaches for Boosts do not pay the send itself.
    let shell = |amount| {
        let mut ledger = net.ledger();
        let wallet = ledger.accounts.get_mut(&net.wallet().0).unwrap();
        wallet.money.insert(SHELL_CURRENCY_ID, amount);
    };
    shell(PROPOSAL_CREATION_FEE + 2 * tee_market_api::MINING_ROUTE);
    let short = answer(client.propose(ENDPOINT, true, NACKL)).await;
    assert!(matches!(short, Err(Error::Unavailable(_))), "{short:?}");
    assert_eq!(client.proposals().await.unwrap(), []);
    // The money, the Book's fee, the delivery and the callback, to the last base unit.
    let exact = tee_market_api::ROOT_REPLY
        + tee_market_api::BOOK_FEE
        + tee_market_api::MINING_ROUTE
        + tee_market_api::CALLBACK_FEE;
    shell(exact - 1);
    let short = answer(client.sync_mining_providers(MODEL)).await;
    assert!(matches!(short, Err(Error::Unavailable(_))), "{short:?}");
    shell(exact);
    let synced = answer(client.sync_mining_providers(MODEL)).await;
    assert_eq!(synced, Ok(()));
    shell(5_000 * SHELL);

    // Another program of the wallet, as the seller in the Miner, sends the later nonce.
    let later = async || {
        while net.lost.load(SeqCst) {
            tokio::task::yield_now().await;
        }
        let nonce = (u64::from(net.ledger().time) + 1) * 1_000;
        let args = tee_market_api::BoostsVoteReclaim {
            id: 9,
            wallet_key: wallet_key(),
        };
        let call = WalletCall {
            to: net.boosts().0,
            method: "boosts.vote_reclaim".into(),
            body: json!({"bytes": hex::encode(args.to_bytes())}),
            value: 0,
        };
        let _ = net.wallet_send(&wallet_key(), nonce, call).await;
    };
    net.lost.store(true, SeqCst);
    let (gone, ()) = answer(async { tokio::join!(client.withdraw_nackl(), later()) }).await;
    assert!(matches!(gone, Err(Error::Refused(_))), "{gone:?}");
    net.advance(0, 2).await;
    net.lost.store(true, SeqCst);
    let wait = std::time::Duration::from_millis(20);
    let open = tokio::time::timeout(wait, client.withdraw_nackl()).await;
    assert!(open.is_err(), "{open:?}");
    let next = client.withdraw_nackl().await;
    assert!(matches!(next, Err(Error::Unresolved(_))), "{next:?}");
    later().await;
    net.advance(0, 0).await;
    // A chain that says that it ran the call is right, whatever nonce came first.
    net.runs.store(true, SeqCst);
    let next = answer(client.withdraw_nackl()).await;
    assert_eq!(next, Ok(100 * NACKL));
    // One read brings its run and that of a later send.
    net.advance(0, 0).await;
    net.stopped.store(true, SeqCst);
    let blocks = async {
        while net.ledger().queue.is_empty() {
            tokio::task::yield_now().await;
        }
        {
            let mut ledger = net.ledger();
            let nonce = ledger.queue.back().unwrap().nonce;
            while ledger.step() {}
            let later = json!({"nonce": nonce + 1});
            ledger.log(net.wallet().0, "tee.wallet.sent", later, None);
        }
        net.stopped.store(false, SeqCst);
        net.news.notify_one();
    };
    let withdraw = client.withdraw_nackl();
    let (both, ()) = answer(async { tokio::join!(withdraw, blocks) }).await;
    assert_eq!(both, Ok(0));
}

/// The NACKL vote §3: the root refuses a proposal after the 1000 SHELL went out. The call says so,
/// also when Boosts changed again before a read, which drops its record of the refusal.
#[tokio::test]
async fn a_proposal_that_the_root_refuses_comes_back() {
    for seen in [true, false] {
        let net = Net::new();
        let client = client(&net).await;
        migrate(&net, &client, 100 * NACKL).await;
        net.advance(0, 0).await;
        let boosts = net.money(net.boosts(), SHELL_CURRENCY_ID);
        let root = k1::mining_root(&net.market).0;
        let blocks = async {
            while !net.ledger().queue.iter().any(|m| full(m.to) == root) {
                tokio::task::yield_now().await;
            }
            let mut ledger = net.ledger();
            ledger.root_knows(root, 0);
            if !seen {
                while ledger.step() {}
                deliver(&net, &mut ledger, SHELL);
                while ledger.step() {}
            }
            drop(ledger);
            net.news.notify_one();
        };
        let propose = client.propose(ENDPOINT, true, NACKL);
        let (refused, ()) = answer(async { tokio::join!(propose, blocks) }).await;
        assert!(
            matches!(refused, Err(Error::Refused(_))),
            "{seen}: {refused:?}"
        );
        net.advance(0, 0).await;
        assert_eq!(client.mining().await.unwrap().locked, 100 * NACKL);
        assert!(net.money(net.boosts(), SHELL_CURRENCY_ID) >= boosts + PROPOSAL_CREATION_FEE);

        // The refusal that Boosts recorded holds no next proposal back.
        net.ledger().root_knows(root, 100 * NACKL);
        net.fund(net.wallet(), SHELL_CURRENCY_ID, PROPOSAL_CREATION_FEE);
        let again = answer(client.propose(ENDPOINT, true, NACKL)).await;
        assert!(again.is_ok(), "{seen}: {again:?}");
    }
}

/// The NACKL vote §§3-4: while a vote or a reclaim waits, the root refuses an earlier proposal that a
/// time limit cut off. That refusal and its 1000 SHELL in Boosts answer only the proposal.
#[tokio::test]
async fn a_refused_proposal_answers_no_other_call() {
    // The earlier proposal is still on its way to Boosts, or already on its way to the root.
    for (reclaim, steps) in [(false, 4), (false, 5), (true, 4), (true, 5)] {
        let net = Net::new();
        let client = client(&net).await;
        migrate(&net, &client, 100 * NACKL).await;
        net.fund(net.wallet(), SHELL_CURRENCY_ID, 2 * PROPOSAL_CREATION_FEE);
        let id = client.propose(ENDPOINT, true, 40 * NACKL).await.unwrap();
        let root = k1::mining_root(&net.market).0;
        let proposal = {
            let ledger = net.ledger();
            let mut proposals = ledger.accounts.iter().filter(|(_, a)| a.code == Code::Vote);
            *proposals.next().unwrap().0
        };
        if reclaim {
            net.advance(1_000, VOTE_PERIOD_S).await;
            assert!(client.finalize_vote(id).await.unwrap());
        }
        net.advance(0, 0).await;
        cut(&net, steps, client.propose(OTHER, true, NACKL)).await;
        net.views(50).await;
        net.ledger().held = vec![root, proposal];
        let blocks = async {
            tokio::task::yield_now().await;
            net.stopped.store(false, SeqCst);
            net.news.notify_one();
            while !net.ledger().queue.iter().any(|m| full(m.to) == proposal) {
                tokio::task::yield_now().await;
            }
            net.views(20).await;
            net.ledger().root_knows(root, 0);
            net.ledger().held = vec![proposal];
            net.views(20).await;
            net.ledger().held.clear();
            net.news.notify_one();
        };
        let said = answer(async {
            match reclaim {
                true => tokio::join!(client.reclaim_votes(id), blocks).0,
                false => {
                    let vote = client.vote(id, true, NACKL);
                    tokio::join!(vote, blocks).0.map(|()| NACKL)
                }
            }
        });
        let nackl = if reclaim { 40 * NACKL } else { NACKL };
        assert_eq!(said.await, Ok(nackl), "reclaim {reclaim} after {steps}");
    }
}

/// The Boosts migration: a cancelled one ends for good and returns the deposit.
#[tokio::test]
async fn a_cancelled_migration_returns_the_deposit() {
    let net = Net::new();
    let client = client(&net).await;
    net.fund(net.wallet(), NACKL_CURRENCY_ID, 5 * NACKL);
    assert!(!client.fund_migration(5 * NACKL).await.unwrap());
    client.cancel_migration().await.unwrap();
    let cancelled = client.mining().await.unwrap();
    assert_eq!(cancelled.migration, Some(Migration::Cancelled));
    assert_eq!(
        (cancelled.boosts_nackl, cancelled.wallet_nackl),
        (5 * NACKL, 0)
    );
    assert_eq!(client.withdraw_nackl().await.unwrap(), 5 * NACKL);
    net.advance(0, 0).await;
    assert_eq!(client.mining().await.unwrap().wallet_nackl, 5 * NACKL);
    let refused = client.submit_migration_record(b"no record").await;
    assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
}
