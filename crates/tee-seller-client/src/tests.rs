//! The seller's client against scripted events (P2, V4, G11, W1, W6) and its collateral against
//! recorded vendor answers of the existing genuine fixtures (V10).
use super::*;
use sev::{
    firmware::guest::{AttestationReport, KeyInfo},
    parser::ByteParser,
};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use tee_miner_verifier::{
    prepare_collateral, CollateralPreparationCall, SnpCollateral, SnpKeyType, SnpProduct,
};
use tokio::sync::Notify;

/// A dstack SNP report of a Milan chip with its KDS collateral, valid at `SNP_NOW`.
const SNP_CALL: &str =
    include_str!("../../../tests/tee-verifier/fixtures/cache_preparation_call.json");
const SNP_NOW: u64 = 1_793_318_400;
/// The same report.
const SNP_REPORT: &[u8] =
    include_bytes!("../../../tests/tee-verifier/fixtures/dstack/snp_v3_report.bin");
/// Its chip id, and its REPORTED_TCB as a KDS query.
const CHIP: &str = "38d174589d2dff97a6d40cb9f9d90b9507c027491219083cef3ce73ed18f7289\
                    142d941ad61eabecd27d25f268c1095d665f6001358e98a4769c82734a6bb877";
const TCB: &str = "blSPL=4&teeSPL=0&snpSPL=23&ucodeSPL=213";
/// A dstack TDX quote with its PCS collateral, valid at `TDX_NOW`.
const TDX_CALL: &str =
    include_str!("../../../tests/tee-verifier/fixtures/legacy/derived/preparation-call.json");
const TDX_NOW: u64 = 1_771_459_200;
/// The verifier's synthetic VLEK hierarchy: ARK-Genoa, the ASVK `SEV-VLEK-Genoa`, a VLEK and the
/// ARK's CRL, valid at `VLEK_NOW`.
const VLEK_ARK: &[u8] =
    include_bytes!("../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-ark.der");
const VLEK_ASVK: &[u8] =
    include_bytes!("../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-asvk.der");
const VLEK: &[u8] =
    include_bytes!("../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-vlek.der");
const VLEK_CRL: &[u8] =
    include_bytes!("../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-ark-crl.der");
const VLEK_NOW: u64 = 1_800_000_000;

const WALLET: [u8; 64] = [0x51; 64];
const VERIFIER: [u8; 64] = [0x52; 64];
const NITRO: [u8; 64] = [0x53; 64];
const OPERATOR: [u8; 32] = [0x54; 32];
const ORDER: u64 = 7;
const OTHER: [u8; 64] = [0x59; 64];
const RELEASES: [u8; 64] = [0x5a; 64];

fn fixture(text: &str) -> CollateralPreparationCall {
    serde_json::from_str(text).unwrap()
}

fn event(source: [u8; 64], name: &str, data: Value) -> Event {
    static ID: AtomicU64 = AtomicU64::new(0);
    Event {
        chain_order: String::new(),
        id: ID.fetch_add(1, Ordering::SeqCst).to_be_bytes().to_vec(),
        source,
        name: name.into(),
        data,
        block_time: 1,
    }
}

/// V10: the fields of an event of an order, and a `deploy.success` of the Nitro verifier `source`.
fn of_order(order: u64, wallet: [u8; 64], operator: [u8; 32]) -> Value {
    json!({"order":order,"wallet":hex::encode(wallet),"operator":hex::encode(operator)})
}
fn success(source: [u8; 64], order: u64, wallet: [u8; 64], operator: [u8; 32], ip: &str) -> Event {
    success_at(source, of_order(order, wallet, operator), wallet, api(ip))
}
fn success_at(source: [u8; 64], mut data: Value, wallet: [u8; 64], at: SocketAddr) -> Event {
    let reader = SigningKey::from_bytes(&[0x55; 32]).verifying_key();
    let sealed = address::seal(&reader.to_bytes(), address::ANSWER, &wallet, at).unwrap();
    data["address"] = hex::encode(sealed).into();
    event(source, "deploy.success", data)
}

fn ours(ip: &str) -> Event {
    success(NITRO, ORDER, WALLET, OPERATOR, ip)
}

/// The operator API of the machine `ip` on the port of a machine without launch data.
fn api(ip: &str) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), 8700)
}

/// V4: the entry of a `prepare_collateral` of `caller`, emitted by `source`.
fn entry(source: [u8; 64], caller: [u8; 64], key: u8, expires_at: u64) -> Event {
    let data = json!({"caller":hex::encode(caller),"cache_key":hex::encode([key; 32]),
        "expires_at":expires_at});
    event(source, "tee.collateral", data)
}
fn collateral(caller: [u8; 64], key: u8, expires_at: u64) -> Event {
    entry(VERIFIER, caller, key, expires_at)
}

fn registration_of(source: [u8; 64], expires_at: u64) -> Event {
    let data = json!({"wallet_id":hex::encode([0x55; 32]),"miner_pubkey":hex::encode([0x56; 32]),
        "tls_spki_sha256":hex::encode([0x57; 32]),"platform":"snp","release_id":hex::encode([0x58; 32]),
        "issued_at":1,"expires_at":expires_at});
    event(source, "tee.registration_v2", data)
}
fn registration(expires_at: u64) -> Event {
    registration_of(WALLET, expires_at)
}

/// G11: the event of `source` of a refused message to `to`; the script gives it the ingress
/// nonce of the send that it answers, or of an older one for `stale`.
fn failed_of(source: [u8; 64], to: [u8; 64], stale: bool, status: u64) -> Event {
    let data = json!({"to":hex::encode(to),"stale":stale,"status":status});
    event(source, "tee.call.failed", data)
}
fn failed(stale: bool, status: u64) -> Event {
    failed_of(WALLET, VERIFIER, stale, status)
}

/// W1: the seller wallet's event of an executed `send`.
fn wallet_sent(source: [u8; 64], nonce: u64) -> Event {
    let data = json!({"nonce":nonce,"to":hex::encode(VERIFIER),"value":"0"});
    event(source, "tee.wallet.sent", data)
}

fn seller() -> Seller {
    Seller {
        wallet: WALLET,
        wallet_key: Zeroizing::new(hex::encode([0x55; 32]).into_bytes()),
        verifier: VERIFIER,
        releases: RELEASES,
        nitro: NITRO,
        operator: OPERATOR,
        order: ORDER,
        models: json!({"canonical":{"prices":[3,2,5],"deals":4}}),
        address: None,
        verifier_wasm: None,
    }
}

/// A scripted chain: its read after the last one never ends, because the client repeats a failed
/// read, and reports the end of the script.
trait Scripted: Chain {
    fn ended(&self) -> &Notify;
}

/// The client's `run` until it fails or the script ends.
async fn run(
    chain: &impl Scripted,
    miner: &dyn Miner,
    vendor: &dyn Vendor,
    seller: &Seller,
) -> Result<Infallible, String> {
    run_with(chain, miner, vendor, seller, CollateralInput::Cache).await
}
async fn run_with(
    chain: &impl Scripted,
    miner: &dyn Miner,
    vendor: &dyn Vendor,
    seller: &Seller,
    input: CollateralInput,
) -> Result<Infallible, String> {
    tokio::select! {
        biased;
        failed = super::run_with(chain, miner, vendor, seller, input) => failed,
        () = chain.ended().notified() => Err("the script has no more events".into()),
    }
}

/// A chain that fails its `failing` first reads, then brings its reads in turn and, after each `send` but the `untaken` first ones, which
/// the node does not take, and the `lost` next ones, the wallet's `tee.wallet.sent` with the next
/// answer, which the next `unanswered` ones also get but without the node's answer to the send; a
/// read with nothing left ends the script. Its block time is 5 s at the first read and `step_ms`
/// later at each next one. The `queued` first sends the node queues and never executes; its
/// status of them is `left` when they left the queue unconsumed.
#[derive(Default)]
struct Script {
    reads: Mutex<VecDeque<Vec<Event>>>,
    answers: Mutex<VecDeque<Vec<Event>>>,
    sent: Mutex<Vec<(Vec<u8>, u64, WalletCall)>>,
    step_ms: u64,
    served: AtomicU64,
    untaken: AtomicU64,
    refusal: Option<&'static str>,
    lost: AtomicU64,
    unanswered: AtomicU64,
    queued: AtomicU64,
    left: bool,
    statuses: Mutex<Vec<(String, String)>>,
    verifier_funding: Option<(u64, u128, u128)>,
    wallet_funding: Option<(u64, u128, u128)>,
    failing: AtomicU64,
    /// The next reads of the wallet's funds that fail.
    unread: AtomicU64,
    /// K4: the code of the verifier, and the reads after which the network gives it.
    code: Option<(u64, Vec<u8>)>,
    ended: Notify,
    /// M 3.1: whether the client waits for the effect of its own message, now and at each read.
    waiting: AtomicBool,
    paces: Mutex<Vec<bool>>,
}
impl Scripted for Script {
    fn ended(&self) -> &Notify {
        &self.ended
    }
}

#[async_trait]
impl Chain for Script {
    async fn selected_code(
        &self,
        verifier: [u8; 64],
        selected: tee_seller::network::code::Selected,
    ) -> Option<Arc<[u8]>> {
        assert_eq!(verifier, VERIFIER);
        let (after, code) = self.code.as_ref()?;
        let hash = tee_market_api::blake3::hash(code);
        let named = tee_seller::daughter_chain::package(&hash) == selected.package;
        let read = self.served.load(Ordering::SeqCst) >= *after;
        (named && read).then(|| code[..].into())
    }
    fn waiting_for_effect(&self, waiting: bool) {
        self.waiting.store(waiting, Ordering::SeqCst);
    }
    async fn never_ran(&self, wallet: &[u8; 64], nonce: u64, to: &[u8; 64]) -> bool {
        assert_eq!((*wallet, *to), (WALLET, VERIFIER));
        assert!(self.nonces().contains(&nonce));
        self.left
    }

    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        Ok(([0x77; 32], Some([0x55; 32])))
    }
    fn wallet_public_key(&self, _: &[u8]) -> Result<[u8; 32], String> {
        Ok([0x55; 32])
    }
    async fn wallet_shortfall(
        &self,
        wallet: [u8; 64],
        cost: u128,
    ) -> Result<Option<(u128, u128)>, String> {
        let unread = self.unread.load(Ordering::SeqCst);
        if unread > 0 {
            self.unread.store(unread - 1, Ordering::SeqCst);
            return Err("the Block Manager refused the account read: HTTP 500".into());
        }
        let held = self.wallet_balance(wallet).await;
        Ok(held.filter(|held| *held < cost).map(|held| (cost, held)))
    }
    async fn wallet_balance(&self, account: [u8; 64]) -> Option<u128> {
        let (funded_at, before, after) = match account {
            WALLET => self.wallet_funding?,
            _ => self.verifier_funding?,
        };
        assert!([WALLET, VERIFIER].contains(&account));
        Some(if self.served.load(Ordering::SeqCst) < funded_at {
            before
        } else {
            after
        })
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let failing = self.failing.load(Ordering::SeqCst);
        if failing > 0 {
            self.failing.store(failing - 1, Ordering::SeqCst);
            return Err("the Block Manager query failed".into());
        }
        let pace = self.waiting.load(Ordering::SeqCst);
        self.paces.lock().unwrap().push(pace);
        let events = self.reads.lock().unwrap().pop_front();
        let Some(events) = events else {
            self.ended.notify_one();
            return std::future::pending().await;
        };
        let served = self.served.fetch_add(1, Ordering::SeqCst);
        Ok(ChainUpdate {
            events,
            block_time_ms: 5_000 + served * self.step_ms,
        })
    }
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        self.sent
            .lock()
            .unwrap()
            .push((wallet.to_vec(), nonce_ms, call));
        let untaken = self.untaken.load(Ordering::SeqCst);
        if untaken > 0 {
            self.untaken.store(untaken - 1, Ordering::SeqCst);
            return Err(tee_seller::SendError::Refused(
                self.refusal.unwrap_or("NonceReplay").into(),
            ));
        }
        let queued = self.queued.load(Ordering::SeqCst);
        if queued > 0 {
            self.queued.store(queued - 1, Ordering::SeqCst);
            return Err(tee_seller::SendError::Unknown {
                message_hash: Some(format!("{nonce_ms:064x}")),
                node: Some("http://node.invalid:8600".into()),
            });
        }
        let lost = self.lost.load(Ordering::SeqCst);
        if lost > 0 {
            self.lost.store(lost - 1, Ordering::SeqCst);
            return Ok(());
        }
        // A send beyond the script's answers is not executed, so that the script ends.
        let Some(answer) = self.answers.lock().unwrap().pop_front() else {
            return Ok(());
        };
        let mut events = vec![wallet_sent(WALLET, nonce_ms)];
        let block_time = (5_000 + self.served.load(Ordering::SeqCst) * self.step_ms) / 1000;
        events.extend(answer.into_iter().map(|mut event| {
            if let Some(stale) = event.data.as_object_mut().and_then(|d| d.remove("stale")) {
                let nonce = nonce_ms - u64::from(stale == true);
                event.data["nonce"] = json!(nonce);
                event.block_time = block_time;
            }
            event
        }));
        self.reads.lock().unwrap().push_front(events);
        let unanswered = self.unanswered.load(Ordering::SeqCst);
        if unanswered > 0 {
            self.unanswered.store(unanswered - 1, Ordering::SeqCst);
            return Err(tee_seller::SendError::unknown());
        }
        Ok(())
    }
    async fn message_status(&self, node: &str, message_hash: &str) -> Option<String> {
        let mut statuses = self.statuses.lock().unwrap();
        statuses.push((node.to_owned(), message_hash.to_owned()));
        self.left
            .then(|| self.refusal.unwrap_or("MessageExpired").to_owned())
    }
}

fn script(reads: Vec<Vec<Event>>, answers: Vec<Vec<Event>>) -> Script {
    Script {
        reads: Mutex::new(reads.into()),
        answers: Mutex::new(answers.into()),
        ..Script::default()
    }
}

impl Script {
    fn nonces(&self) -> Vec<u64> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|sent| sent.1)
            .collect()
    }
}

/// The miner's operator API: the SNP fixture's evidence for every nonce, after `not_ready` answers
/// `503 not_ready`.
#[derive(Default)]
struct Machine {
    not_ready: AtomicU64,
    /// The failures of the next requests.
    failures: Mutex<VecDeque<Failure>>,
    attested: Mutex<Vec<SocketAddr>>,
    configs: Mutex<Vec<(SocketAddr, Value)>>,
}

#[async_trait]
impl Miner for Machine {
    async fn attest(&self, api: SocketAddr, _: [u8; 32]) -> Result<Option<Value>, Failure> {
        self.attested.lock().unwrap().push(api);
        if let Some(failure) = self.failures.lock().unwrap().pop_front() {
            return Err(failure);
        }
        let not_ready = self.not_ready.load(Ordering::SeqCst);
        if not_ready > 0 {
            self.not_ready.store(not_ready - 1, Ordering::SeqCst);
            return Ok(None);
        }
        Ok(Some(evidence()))
    }
    async fn config(&self, api: SocketAddr, config: &[u8]) -> Result<(), Failure> {
        if let Some(failure) = self.failures.lock().unwrap().pop_front() {
            return Err(failure);
        }
        let config = serde_json::from_slice(config).unwrap();
        self.configs.lock().unwrap().push((api, config));
        Ok(())
    }
}

fn evidence() -> Value {
    serde_json::from_str::<Value>(SNP_CALL).unwrap()["submission"]["evidence"].clone()
}

/// The chip vendor: the SNP fixture's collateral.
struct Fixed;
#[async_trait]
impl Vendor for Fixed {
    async fn collateral(&self, _: &EvidenceEnvelope) -> Result<Collateral, Failure> {
        Ok(fixture(SNP_CALL).submission.collateral)
    }
}

async fn run_on(script: Script, machine: Machine) -> (Script, Machine, String) {
    let Err(error) = run(&script, &machine, &Fixed, &seller()).await;
    (script, machine, error)
}

async fn run_script(reads: Vec<Vec<Event>>, answers: Vec<Vec<Event>>) -> (Script, Machine, String) {
    run_on(script(reads, answers), Machine::default()).await
}

fn config(ip: &str, address: &str, key: u8) -> (SocketAddr, Value) {
    let config = json!({"address":address,"cache_key":hex::encode([key; 32]),
        "models":seller().models});
    (api(ip), config)
}

const ADDRESS: &str = "203.0.113.7:8701";

#[tokio::test(start_paused = true)]
async fn p2_the_client_prepares_the_collateral_of_its_machine_and_sends_the_key_in_config() {
    let mut other_name = ours("192.0.2.5");
    other_name.name = "deploy.other".into();
    let mut reads = vec![vec![
        other_name,
        success(NITRO, ORDER + 1, WALLET, OPERATOR, "192.0.2.1"),
        success(NITRO, ORDER, OTHER, OPERATOR, "192.0.2.2"),
        success(NITRO, ORDER, WALLET, [0x5b; 32], "192.0.2.3"),
        success(OTHER, ORDER, WALLET, OPERATOR, "192.0.2.4"),
        ours("203.0.113.7"),
        // An entry of an earlier `prepare_collateral` of the seller wallet.
        collateral(WALLET, 0x01, 100),
    ]];
    // The read right before the nonce.
    reads.push(vec![]);
    let answers = vec![vec![
        collateral(OTHER, 0x02, 200),
        collateral(WALLET, 0x03, 300),
    ]];
    let (script, machine, error) = run_script(reads, answers).await;
    assert_eq!(error, "the script has no more events");
    assert_eq!(*machine.attested.lock().unwrap(), [api("203.0.113.7")]);
    // V4, W1: one `prepare_collateral` through the seller wallet, signed with its key, with the
    // miner's evidence and the vendor's collateral in the forms of V10; its nonce is the time of the
    // newest block read, not the host's clock.
    let sent = script.sent.lock().unwrap();
    let [(key, nonce, call)] = &sent[..] else {
        panic!("one send: {sent:?}")
    };
    assert_eq!((key, *nonce), (&*seller().wallet_key, 5_000));
    assert_eq!(
        (call.to, call.method.as_str(), call.value),
        (VERIFIER, PREPARE, 0)
    );
    let prepared = serde_json::to_value(fixture(SNP_CALL).submission.collateral).unwrap();
    assert_eq!(
        call.body,
        json!({"evidence":evidence(),"collateral":prepared})
    );
    // P2: the key of the seller wallet's new entry and the machine's address.
    let configs = machine.configs.lock().unwrap();
    assert_eq!(*configs, [config("203.0.113.7", ADDRESS, 0x03)]);
}

/// P2, V10: a machine that the module gave a random port is asked there, and its buyers get another
/// port, the same in every `config` and at every start of the client, since a new one ends the
/// connections of the buyers. Without the wallet's key there is no address.
#[tokio::test(start_paused = true)]
async fn p2_a_machine_on_a_random_port_has_one_buyer_port() {
    let api: SocketAddr = "203.0.113.7:23456".parse().unwrap();
    let data = of_order(ORDER, WALLET, OPERATOR);
    let ours = success_at(NITRO, data, WALLET, api);
    for _ in 0..3 {
        let selected = event(VERIFIER, CODE_SELECTED, json!({}));
        let reads = vec![vec![ours.clone()], vec![], vec![selected], vec![]];
        let answers = vec![
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x04, 300)],
        ];
        let (_, machine, _) = run_script(reads, answers).await;
        assert_eq!(*machine.attested.lock().unwrap(), [api; 2]);
        let configs = machine.configs.lock().unwrap();
        let addresses = configs.iter().map(|(_, config)| &config["address"]);
        assert_eq!(addresses.collect::<Vec<_>>(), ["203.0.113.7:6031"; 2]);
    }

    let other = Seller {
        wallet_key: Zeroizing::new(hex::encode([0x56; 32]).into_bytes()),
        ..seller()
    };
    let key = |seller: &Seller| SigningKey::from_bytes(&seed(&seller.wallet_key).unwrap());
    let machine = |seller: &Seller| seller.machine(&key(seller), &mut false, &ours);
    assert_eq!(machine(&other), None);
    assert_eq!(machine(&seller()), Some(api));
}

/// T §22.6: a machine delivered before the addresses were encrypted gets its box by a recheck, whose
/// event has order 0. Before the delivery of the own order it is one of an earlier machine.
#[tokio::test(start_paused = true)]
async fn p2_a_recheck_gives_the_address_of_an_earlier_delivery() {
    let recheck = |port| {
        let api = SocketAddr::new("203.0.113.7".parse().unwrap(), port);
        success_at(NITRO, of_order(0, WALLET, OPERATOR), WALLET, api)
    };
    let mut old = of_order(ORDER, WALLET, OPERATOR);
    old["address"] = hex::encode("203.0.113.7").into();
    let old = event(NITRO, "deploy.success", old);
    let foreign = of_order(0, OTHER, OPERATOR);
    let foreign = success_at(NITRO, foreign, WALLET, "203.0.113.7:3000".parse().unwrap());
    let new = vec![recheck(2000), old, foreign, recheck(8700)];
    for events in [new, vec![recheck(2000), ours("203.0.113.7")]] {
        let answers = vec![vec![collateral(WALLET, 0x03, 300)]];
        let (_, machine, _) = run_script(vec![events, vec![]], answers).await;
        assert_eq!(*machine.attested.lock().unwrap(), [api("203.0.113.7")]);
    }
}

/// P2: the buyer port is never the one of the operator API and never one that Linux gives to an
/// outgoing connection (32768 to 60999), for each port that a machine may have.
#[test]
fn p2_every_buyer_port_is_free_on_its_machine() {
    let mut ports = HashSet::new();
    for port in (1024..=u16::MAX).filter(|port| *port != 8700) {
        let api = SocketAddr::new("203.0.113.7".parse().unwrap(), port);
        let buyers = buyer_address(api);
        assert_eq!(buyers.ip(), api.ip());
        assert!((1024..=32767).contains(&buyers.port()), "{api}: {buyers}");
        assert_ne!(buyers.port(), port);
        ports.insert(buyers.port());
    }
    // 64,511 draws of 31,743 ports leave about 13 % of them out.
    assert!(ports.len() > 25_000, "{}", ports.len());
}

/// M 3.1: the client reads per block until the machine of its paid order is delivered, and while its
/// own message is awaited, then every 5 s.
#[tokio::test(start_paused = true)]
async fn the_delivery_of_the_paid_order_is_awaited_per_block() {
    let reads = vec![vec![], vec![], vec![ours("203.0.113.7")], vec![]];
    let (script, _, _) = run_script(reads, vec![vec![collateral(WALLET, 0x03, 300)]]).await;
    let paces = script.paces.lock().unwrap();
    assert_eq!(paces[..3], [true; 3]);
    assert_eq!(paces.last(), Some(&false));
}

#[tokio::test(start_paused = true)]
async fn p2_an_ipv6_machine_has_its_address_in_brackets() {
    let reads = vec![vec![ours("2001:db8::7")], vec![]];
    let answers = vec![vec![collateral(WALLET, 0x03, 300)]];
    let (_, machine, _) = run_script(reads, answers).await;
    let configs = machine.configs.lock().unwrap();
    assert_eq!(
        *configs,
        [config("2001:db8::7", "[2001:db8::7]:8701", 0x03)]
    );
}

#[tokio::test(start_paused = true)]
async fn p2_a_vlek_machine_has_the_address_of_its_cloud_provider_and_the_nonce_of_a_block_read() {
    let seller = Seller {
        address: Some(api("198.51.100.9")),
        ..seller()
    };
    // No `deploy.success`: the read of the block at 5 s right before the nonce sets the clock.
    let script = script(vec![vec![]], vec![vec![collateral(WALLET, 0x03, 300)]]);
    let machine = Machine::default();
    let Err(error) = run(&script, &machine, &Fixed, &seller).await;
    assert_eq!(error, "the script has no more events");
    assert_eq!(script.nonces(), [5_000]);
    assert_eq!(
        *machine.configs.lock().unwrap(),
        [config("198.51.100.9", "198.51.100.9:8701", 0x03)]
    );
}

#[tokio::test(start_paused = true)]
async fn t14_the_evidence_is_asked_again_after_the_next_chain_read_while_the_miner_is_not_ready() {
    let script = Script {
        step_ms: 1_000,
        ..script(
            vec![vec![ours("203.0.113.7")], vec![], vec![]],
            vec![vec![collateral(WALLET, 0x03, 300)]],
        )
    };
    let machine = Machine {
        not_ready: 1.into(),
        ..Machine::default()
    };
    let (script, machine, _) = run_on(script, machine).await;
    assert_eq!(machine.attested.lock().unwrap().len(), 2);
    // The second answer came after the read of the block at 6 s; the nonce is of the read at 7 s.
    assert_eq!(script.nonces(), [7_000]);
    assert_eq!(
        *machine.configs.lock().unwrap(),
        [config("203.0.113.7", ADDRESS, 0x03)]
    );
}

#[tokio::test(start_paused = true)]
async fn p19_prepare_retries_full_only_after_a_verifier_cache_entry_expires() {
    // A refusal of another nonce is not the outcome. The cache stays full until
    // the previously observed entry expires at 10 s.
    let answers = vec![
        vec![failed(true, 3), failed(false, 1004)],
        vec![failed(true, 3), collateral(WALLET, 0x03, 300)],
    ];
    let reads = vec![
        vec![ours("203.0.113.7"), collateral([0x38; 64], 0x02, 10)],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    ];
    let script = Script {
        step_ms: 1_000,
        ..script(reads, answers)
    };
    let (script, machine, error) = run_on(script, Machine::default()).await;
    assert_eq!(error, "the script has no more events");
    // The refusal is read at 7 s. 8 s and 9 s leave capacity unchanged.
    assert_eq!(script.nonces(), [6_000, 11_000]);
    assert_eq!(machine.attested.lock().unwrap().len(), 2);
    assert_eq!(
        *machine.configs.lock().unwrap(),
        [config("203.0.113.7", ADDRESS, 0x03)]
    );
}

#[tokio::test(start_paused = true)]
async fn p19_prepare_retries_frozen_only_after_verifier_funding_increases() {
    let reads = vec![
        vec![ours("203.0.113.7")],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    ];
    let answers = vec![vec![failed(false, 12)], vec![collateral(WALLET, 0x03, 300)]];
    let script = Script {
        step_ms: 1_000,
        verifier_funding: Some((6, 10_000_000_000, 200_000_000_000)),
        ..script(reads, answers)
    };
    let (script, machine, error) = run_on(script, Machine::default()).await;
    assert_eq!(error, "the script has no more events");
    // The verifier receives native funding at 10 s.
    assert_eq!(script.nonces(), [6_000, 11_000]);
    assert_eq!(
        *machine.configs.lock().unwrap(),
        [config("203.0.113.7", ADDRESS, 0x03)]
    );
}

/// G6, P19: funding that arrives before the client first reads the verifier's balance after a
/// FROZEN refusal still counts as an increase over the balance before the refused call.
#[tokio::test(start_paused = true)]
async fn p19_prepare_retries_frozen_after_funding_that_arrived_before_the_refusal_was_read() {
    let reads = vec![
        vec![ours("203.0.113.7")],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    ];
    let answers = vec![vec![failed(false, 12)], vec![collateral(WALLET, 0x03, 300)]];
    let script = Script {
        step_ms: 1_000,
        // The funding is in the block of the read that brings the refusal (7 s).
        verifier_funding: Some((3, 10_000_000_000, 200_000_000_000)),
        ..script(reads, answers)
    };
    let (script, machine, error) = run_on(script, Machine::default()).await;
    assert_eq!(error, "the script has no more events");
    assert_eq!(script.nonces(), [6_000, 9_000]);
    assert_eq!(
        *machine.configs.lock().unwrap(),
        [config("203.0.113.7", ADDRESS, 0x03)]
    );
}

/// P2: a lasting refusal is not prepared again at a newer block; only the verifier's next policy
/// selection (K4) sends it again.
#[tokio::test(start_paused = true)]
async fn p2_a_lasting_refusal_of_prepare_collateral_waits_for_the_next_policy_selection() {
    let answers = vec![vec![failed(false, 7)], vec![collateral(WALLET, 0x03, 300)]];
    let selected = event(VERIFIER, "tee.code.selected", json!({}));
    let reads = vec![
        vec![ours("203.0.113.7")],
        vec![],
        vec![],
        vec![],
        vec![selected],
        vec![],
    ];
    let script = Script {
        step_ms: 1_000,
        ..script(reads, answers)
    };
    let (script, machine, error) = run_on(script, Machine::default()).await;
    assert_eq!(error, "the script has no more events");
    // No send at the blocks of 8 s and 9 s; the selection is read at 10 s, and the read before
    // the next nonce is at 11 s.
    assert_eq!(script.nonces(), [6_000, 11_000]);
    assert_eq!(
        *machine.configs.lock().unwrap(),
        [config("203.0.113.7", ADDRESS, 0x03)]
    );
}

/// P2, V5: with the raw input, `config` carries the original collateral and no wallet call is
/// made.
#[tokio::test(start_paused = true)]
async fn p2_the_raw_input_puts_the_original_collateral_in_config() {
    let script = script(vec![vec![ours("203.0.113.7")], vec![]], vec![]);
    let machine = Machine::default();
    let Err(error) = run_with(&script, &machine, &Fixed, &seller(), CollateralInput::Raw).await;
    assert_eq!(error, "the script has no more events");
    assert!(script.nonces().is_empty());
    let configs = machine.configs.lock().unwrap();
    let [(_, config)] = configs.as_slice() else {
        panic!("one config");
    };
    assert_eq!(
        config["collateral"],
        serde_json::to_value(fixture(SNP_CALL).submission.collateral).unwrap()
    );
    assert!(config.get("cache_key").is_none());
}

/// P19: a send without its outcome is never sent again on silence, whether or not its
/// `tee.wallet.sent` was read: its absence past the expiry does not prove non-execution.
#[tokio::test(start_paused = true)]
async fn p19_a_call_without_its_outcome_is_never_sent_again_on_silence() {
    for lost in [1, 0] {
        let answers = match lost {
            1 => vec![vec![collateral(WALLET, 0x03, 300)]],
            _ => vec![vec![], vec![collateral(WALLET, 0x03, 300)]],
        };
        let mut reads = vec![vec![ours("203.0.113.7")]];
        reads.extend(std::iter::repeat_n(vec![], 6));
        let script = Script {
            step_ms: 100_000,
            lost: lost.into(),
            ..script(reads, answers)
        };
        let (script, machine, _) = run_on(script, Machine::default()).await;
        assert_eq!(script.nonces(), [105_000], "lost {lost}: not sent again");
        assert!(machine.configs.lock().unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn consolidated_a_wallet_send_to_another_destination_does_not_confirm_collateral() {
    let mut unrelated = wallet_sent(WALLET, 6_000);
    unrelated.data["to"] = json!(hex::encode(OTHER));
    let reads = vec![
        vec![ours("203.0.113.7")],
        vec![],
        vec![unrelated, collateral(WALLET, 0x07, 700)],
        vec![],
    ];
    let script = Script {
        step_ms: 1_000,
        lost: 1.into(),
        ..script(reads, vec![])
    };
    let (script, machine, _) = run_on(script, Machine::default()).await;
    assert_eq!(script.nonces(), [6_000]);
    assert!(machine.configs.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn p2_g11_only_the_events_of_the_wallet_and_the_verifier_are_the_outcome_of_the_call() {
    // Another emitter's `tee.wallet.sent` of the client's nonce and of a higher one.
    let strangers = vec![
        wallet_sent(OTHER, 105_000),
        wallet_sent(OTHER, 105_001),
        collateral(WALLET, 0x07, 700),
    ];
    let mut reads = vec![vec![ours("203.0.113.7")], vec![], strangers];
    reads.extend(std::iter::repeat_n(vec![], 4));
    let answers = vec![vec![
        failed_of(WALLET, OTHER, false, 9),
        failed_of(OTHER, VERIFIER, false, 9),
        failed(true, 9),
        entry(OTHER, WALLET, 0x08, 800),
        collateral(WALLET, 0x03, 300),
    ]];
    let script = Script {
        step_ms: 100_000,
        ..script(reads, answers)
    };
    let (script, machine, _) = run_on(script, Machine::default()).await;
    assert_eq!(script.nonces(), [105_000]);
    assert_eq!(
        *machine.configs.lock().unwrap(),
        [config("203.0.113.7", ADDRESS, 0x03)]
    );
}

/// P2, P5, V6: a new entry is prepared when the entry would shorten the next V6 term, renewed
/// halfway through the issued one (issued at 1): not for a term of `registration_s` = 199 whose
/// next one ends at 299, but for one of 298 whose next one would end at 448.
#[tokio::test(start_paused = true)]
async fn p2_an_entry_that_would_shorten_the_next_v6_term_prepares_the_newest_collateral_again() {
    let shortened = registration(299);
    // Each prepare reads the chain right before its nonce.
    let reads = vec![
        vec![ours("203.0.113.7")],
        vec![],
        vec![registration(200)],
        vec![],
        vec![shortened.clone()],
        vec![],
        // A read that brings an event again, and a registration of another emitter.
        vec![shortened],
        vec![registration_of(OTHER, 400)],
    ];
    let answers = vec![
        vec![collateral(WALLET, 0x03, 300)],
        vec![collateral(WALLET, 0x04, 400)],
    ];
    let (script, machine, error) = run_script(reads, answers).await;
    assert_eq!(error, "the script has no more events");
    // W1: the nonces strictly increase above the block time.
    assert_eq!(script.nonces(), [5_000, 5_001]);
    assert_eq!(machine.attested.lock().unwrap().len(), 2);
    let configs = machine.configs.lock().unwrap();
    let expected = [
        config("203.0.113.7", ADDRESS, 0x03),
        config("203.0.113.7", ADDRESS, 0x04),
    ];
    assert_eq!(*configs, expected);
}

/// P2, V6: a registration that the release's recorded retirement cutoff ends together with the
/// entry needs no fresh vendor material: the next V6 term cannot pass that cutoff.
#[tokio::test(start_paused = true)]
async fn p2_the_retirement_cutoff_and_not_the_entry_bounds_the_next_v6_term() {
    let retiring = event(
        RELEASES,
        "tee.release.retiring",
        json!({"release_id":hex::encode([0x58; 32]),"retire_at":300}),
    );
    let reads = vec![
        vec![ours("203.0.113.7")],
        vec![],
        vec![retiring, registration(300)],
        vec![],
    ];
    let answers = vec![vec![collateral(WALLET, 0x03, 300)]];
    let (script, machine, error) = run_script(reads, answers).await;
    assert_eq!(error, "the script has no more events");
    assert_eq!(script.nonces(), [5_000]);
    assert_eq!(machine.attested.lock().unwrap().len(), 1);
}

/// P2, K4, V4: a policy selection of the verifier, while the registration and the entry still
/// have time left, prepares the entry again at once; a selection in force changes its key, which
/// `config` then carries, and a selection of another emitter is not the verifier's.
#[tokio::test(start_paused = true)]
async fn p2_k4_a_policy_selection_in_force_supplies_the_new_cache_key_without_a_registration() {
    for (key, configs) in [(0x04, 2), (0x03, 1)] {
        let reads = vec![
            vec![ours("203.0.113.7")],
            vec![],
            // The entry ends after the next V6 term of this registration.
            vec![registration(200)],
            vec![event(OTHER, CODE_SELECTED, json!({}))],
            vec![event(VERIFIER, CODE_SELECTED, json!({}))],
            vec![],
        ];
        let answers = vec![
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, key, 300)],
        ];
        let (script, machine, error) = run_script(reads, answers).await;
        assert_eq!(error, "the script has no more events");
        assert_eq!(script.nonces(), [5_000, 5_001], "key {key}");
        // A selection that leaves the key unchanged sends no new `config`.
        let expected = [
            config("203.0.113.7", ADDRESS, 0x03),
            config("203.0.113.7", ADDRESS, 0x04),
        ];
        assert_eq!(*machine.configs.lock().unwrap(), expected[..configs]);
    }
}

/// K4: a verifier executable whose one data segment holds the `tee.policy.v1` record of a policy
/// effective at chain time 8 s.
fn policy_wasm() -> Vec<u8> {
    let json =
        br#"{"critical":false,"current":{},"effective_at":"8","previous":{},"scope":"snp:*:*"}"#;
    let mut segment = b"tee.policy.v1\0".to_vec();
    segment.extend((json.len() as u32).to_le_bytes());
    segment.extend(json);
    let mut data = vec![1, 0, 0x41, 0, 0x0b, segment.len() as u8];
    data.extend(&segment);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend([11, data.len() as u8]);
    wasm.extend(&data);
    wasm
}
/// Its BLAKE3 code hash.
const POLICY_WASM_HASH: &str = "7700e032ff7153118e65395da4cf6591677389e144dbb565c6ed8c706664c934";
/// The BLAKE3 code hash of the executable without any data section.
const RECORDLESS_WASM_HASH: &str =
    "0d66d411a21e80d93afa1487b002a1867432c04ba1d08dc790d259639f6a69c4";

/// An event at the block time `at` in seconds.
fn at(at: u64, mut event: Event) -> Event {
    event.block_time = at;
    event
}

/// K4, V4, P2: a selection whose opened policy takes effect later keeps the key until then; the
/// first event at or after its `effective_at` prepares the entry once more and supplies the new key
/// in `config`, without a registration. Without the opening, nothing more is prepared.
#[tokio::test(start_paused = true)]
async fn k4_p2_a_selection_effective_later_supplies_the_new_cache_key_at_its_effective_at() {
    let wasm = policy_wasm();
    let mut other = wasm.clone();
    *other.last_mut().unwrap() = b'x';
    let missing = b"\0asm\x01\0\0\0".to_vec();
    // The opening; other bytes under its hash; another selected hash; an executable of that hash
    // without the record; no executable.
    let cases = [
        (Some(wasm.clone()), POLICY_WASM_HASH.to_owned(), true),
        (Some(other), POLICY_WASM_HASH.to_owned(), false),
        (Some(wasm), hex::encode([0x5b; 32]), false),
        (Some(missing), RECORDLESS_WASM_HASH.to_owned(), false),
        (None, POLICY_WASM_HASH.to_owned(), false),
    ];
    for (verifier_wasm, code_hash, opened) in cases {
        let selected = json!({"selected_code_id":hex::encode([7u8; 32]),"code_hash":code_hash});
        let reads = vec![
            vec![ours("203.0.113.7")],
            vec![],
            vec![at(2, event(VERIFIER, CODE_SELECTED, selected))],
            // The selection prepares at once under the previous policy: the same key.
            vec![],
            vec![at(7, event(OTHER, "tee.other", json!({})))],
            vec![at(8, event(OTHER, "tee.other", json!({})))],
            vec![],
            vec![at(9, event(OTHER, "tee.other", json!({})))],
        ];
        let answers = vec![
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x04, 300)],
        ];
        let seller = Seller {
            verifier_wasm,
            ..seller()
        };
        // Each read is a block 1 s later, so each nonce tells the read before its send.
        let script = Script {
            step_ms: 1_000,
            ..script(reads, answers)
        };
        let machine = Machine::default();
        let Err(error) = run(&script, &machine, &Fixed, &seller).await;
        assert_eq!(error, "the script has no more events");
        let configs = machine.configs.lock().unwrap();
        if opened {
            // Not at the event of 7 s: at the one of 8 s, whose read is the 8th.
            assert_eq!(script.nonces(), [6_000, 9_000, 13_000]);
            let expected = [
                config("203.0.113.7", ADDRESS, 0x03),
                config("203.0.113.7", ADDRESS, 0x04),
            ];
            assert_eq!(*configs, expected);
        } else {
            assert_eq!(script.nonces(), [6_000, 9_000], "{code_hash}");
            assert_eq!(*configs, [config("203.0.113.7", ADDRESS, 0x03)]);
        }
    }
}

/// K4, V4: without a file the opening comes with the code from the network, also when that gives it
/// only with a later read.
#[tokio::test(start_paused = true)]
async fn k4_the_code_of_the_network_opens_the_selection_without_a_file() {
    for after in [0, 5] {
        let selected = json!({"selected_code_id":hex::encode([7u8; 32]),
            "code_hash":POLICY_WASM_HASH});
        let reads = vec![
            vec![ours("203.0.113.7")],
            vec![],
            vec![at(2, event(VERIFIER, CODE_SELECTED, selected))],
            vec![],
            vec![at(7, event(OTHER, "tee.other", json!({})))],
            vec![at(8, event(OTHER, "tee.other", json!({})))],
            vec![],
            vec![at(9, event(OTHER, "tee.other", json!({})))],
        ];
        let answers = vec![
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x04, 300)],
        ];
        let script = Script {
            step_ms: 1_000,
            code: Some((after, policy_wasm())),
            ..script(reads, answers)
        };
        let machine = Machine::default();
        let Err(error) = run(&script, &machine, &Fixed, &seller()).await;
        assert_eq!(error, "the script has no more events");
        assert_eq!(script.nonces(), [6_000, 9_000, 13_000], "{after}");
        assert_eq!(machine.configs.lock().unwrap().len(), 2);
    }
}

/// P2, K4: a selection in force at once, read while `send` waits for the outcome of an entry
/// that the verifier made under the old policy, prepares the entry again after that call, and its
/// new key follows in `config` without a registration.
#[tokio::test(start_paused = true)]
async fn p2_k4_a_selection_read_while_send_waits_supplies_the_new_cache_key() {
    let reads = vec![
        vec![ours("203.0.113.7")],
        // The read right before the nonce brings the selection.
        vec![event(VERIFIER, CODE_SELECTED, json!({}))],
        vec![],
    ];
    let answers = vec![
        vec![collateral(WALLET, 0x03, 300)],
        vec![collateral(WALLET, 0x04, 300)],
    ];
    let (script, machine, error) = run_script(reads, answers).await;
    assert_eq!(error, "the script has no more events");
    assert_eq!(script.nonces(), [5_000, 5_001]);
    let expected = [
        config("203.0.113.7", ADDRESS, 0x03),
        config("203.0.113.7", ADDRESS, 0x04),
    ];
    assert_eq!(*machine.configs.lock().unwrap(), expected);
}

/// P2, V6: a release's retirement cutoff read while `send` waits for its outcome takes effect in
/// the client's loop as if read there: the registration that the cutoff ends together with the
/// entry needs no fresh vendor material.
#[tokio::test(start_paused = true)]
async fn p2_a_retirement_cutoff_read_while_send_waits_still_bounds_the_next_v6_term() {
    let retiring = event(
        RELEASES,
        "tee.release.retiring",
        json!({"release_id":hex::encode([0x58; 32]),"retire_at":300}),
    );
    let reads = vec![
        vec![ours("203.0.113.7")],
        // The read right before the nonce brings the cutoff.
        vec![retiring],
        vec![registration(300)],
        vec![],
    ];
    let answers = vec![
        vec![collateral(WALLET, 0x03, 300)],
        vec![collateral(WALLET, 0x04, 300)],
    ];
    let (script, machine, error) = run_script(reads, answers).await;
    assert_eq!(error, "the script has no more events");
    assert_eq!(script.nonces(), [5_000]);
    assert_eq!(
        *machine.configs.lock().unwrap(),
        [config("203.0.113.7", ADDRESS, 0x03)]
    );
}

/// K4, P2: a selection effective later, read while `send` waits for its outcome or as the end of
/// the wait after a lasting refusal, still prepares the entry again at the first event at or after
/// its `effective_at`, which supplies the new key.
#[tokio::test(start_paused = true)]
async fn k4_p2_a_selection_read_inside_prepare_supplies_the_new_cache_key_at_its_effective_at() {
    let selected = || {
        let data = json!({"selected_code_id":hex::encode([7u8; 32]),"code_hash":POLICY_WASM_HASH});
        at(2, event(VERIFIER, CODE_SELECTED, data))
    };
    let later = |at_s| at(at_s, event(OTHER, "tee.other", json!({})));
    // While `send` waits: the read right before the first nonce brings the selection.
    let in_send = (
        vec![
            vec![ours("203.0.113.7")],
            vec![selected()],
            vec![],
            vec![later(7)],
            vec![later(8)],
            vec![],
            vec![later(9)],
        ],
        vec![
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x04, 300)],
        ],
        // The nonce of each read before a send: 6 s, then 8 s after the outcome read; the third
        // send's read follows the reads of 7 s and 8 s.
        [6_000, 8_000, 12_000],
    );
    // A lasting refusal, whose wait the selection ends.
    let in_wait = (
        vec![
            vec![ours("203.0.113.7")],
            vec![],
            vec![selected()],
            vec![],
            vec![],
            vec![later(7)],
            vec![later(8)],
            vec![],
            vec![later(9)],
        ],
        vec![
            vec![failed(false, 7)],
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x03, 300)],
            vec![collateral(WALLET, 0x04, 300)],
        ],
        [6_000, 9_000, 11_000, 15_000],
    );
    for (reads, answers, nonces) in [
        (in_send.0, in_send.1, &in_send.2[..]),
        (in_wait.0, in_wait.1, &in_wait.2[..]),
    ] {
        let seller = Seller {
            verifier_wasm: Some(policy_wasm()),
            ..seller()
        };
        let script = Script {
            step_ms: 1_000,
            ..script(reads, answers)
        };
        let machine = Machine::default();
        let Err(error) = run(&script, &machine, &Fixed, &seller).await;
        assert_eq!(error, "the script has no more events");
        assert_eq!(script.nonces(), nonces);
        let expected = [
            config("203.0.113.7", ADDRESS, 0x03),
            config("203.0.113.7", ADDRESS, 0x04),
        ];
        assert_eq!(*machine.configs.lock().unwrap(), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn w1_the_nonce_follows_the_sends_of_the_seller_program_and_fails_closed_on_overflow() {
    // A send of the seller program, whose guest clock is ahead of the last block read, and a
    // `tee.wallet.sent` of another emitter.
    let sent = |nonce: u64| {
        let stranger = wallet_sent(OTHER, u64::MAX / 2 + 100);
        vec![
            vec![wallet_sent(WALLET, nonce), stranger, ours("203.0.113.7")],
            vec![],
        ]
    };
    let answers = || vec![vec![collateral(WALLET, 0x03, 300)]];
    let (script, _, _) = run_script(sent(u64::MAX / 2), answers()).await;
    assert_eq!(script.nonces(), [u64::MAX / 2 + 1]);
    let (script, _, error) = run_script(sent(u64::MAX), answers()).await;
    assert_eq!(error, "the wallet nonce overflows");
    assert!(script.sent.lock().unwrap().is_empty());
}

/// The chip vendor: the SNP fixture's collateral after `fetch` of the tokio clock.
struct Late {
    fetch: Duration,
}
#[async_trait]
impl Vendor for Late {
    async fn collateral(&self, _: &EvidenceEnvelope) -> Result<Collateral, Failure> {
        tokio::time::advance(self.fetch).await;
        Ok(fixture(SNP_CALL).submission.collateral)
    }
}

#[tokio::test(start_paused = true)]
async fn p13_w1_the_clients_clock_runs_on_between_reads_and_is_never_set_back() {
    let reads = vec![vec![ours("203.0.113.7")], vec![]];
    let script = Script {
        step_ms: 1_000,
        ..script(reads, vec![vec![collateral(WALLET, 0x03, 300)]])
    };
    let machine = Machine::default();
    let vendor = Late {
        fetch: Duration::from_millis(2_500),
    };
    let Err(error) = run(&script, &machine, &vendor, &seller()).await;
    assert_eq!(error, "the script has no more events");
    // Set at the block of 5 s, the clock ran on through the 2.5 s of the vendor's fetch, and the
    // block of 6 s read right before the nonce does not set it back.
    assert_eq!(script.nonces(), [7_500]);
}

#[tokio::test(start_paused = true)]
async fn p19_a_higher_nonce_of_the_wallet_alone_does_not_send_the_call_again() {
    // The seller program's send of a higher nonce is read without the client's own, whose event can
    // be missing (3.1): the call goes again only once the chain shows that it never ran. A send of
    // the seller program after the client's own does not stop its outcome.
    for (left, nonces) in [(false, vec![205_000]), (true, vec![205_000, 605_000])] {
        let later = wallet_sent(WALLET, 205_500);
        let reads = vec![
            vec![ours("203.0.113.7")],
            vec![],
            vec![later],
            vec![],
            vec![],
        ];
        let answers = vec![vec![
            wallet_sent(WALLET, 805_001),
            collateral(WALLET, 0x03, 300),
        ]];
        let script = Script {
            step_ms: 200_000,
            lost: 1.into(),
            left,
            ..script(reads, answers)
        };
        let (script, machine, error) = run_on(script, Machine::default()).await;
        assert_eq!(error, "the script has no more events");
        assert_eq!(script.nonces(), nonces);
        let sent = script.sent.lock().unwrap();
        assert!(sent.iter().all(|call| call.2.body == sent[0].2.body));
        assert_eq!(machine.attested.lock().unwrap().len(), 1);
        let configs = machine.configs.lock().unwrap();
        assert_eq!(configs.len(), usize::from(left));
    }
}

/// P19, AVM SDK `statuses-and-errors.md`: a queued send without its outcome goes out again only
/// when the node that queued it answers that it left the queue unconsumed, asked once per read
/// of the event view; any other answer keeps it in flight.
#[tokio::test(start_paused = true)]
async fn p19_a_queued_send_goes_out_again_only_when_its_node_says_it_was_not_consumed() {
    for (left, nonces) in [(false, vec![6_000]), (true, vec![6_000, 7_000])] {
        let reads = vec![vec![ours("203.0.113.7")], vec![], vec![], vec![]];
        let script = Script {
            step_ms: 1_000,
            queued: 1.into(),
            left,
            ..script(reads, vec![vec![collateral(WALLET, 0x03, 300)]])
        };
        let (script, machine, error) = run_on(script, Machine::default()).await;
        assert_eq!(error, "the script has no more events");
        assert_eq!(script.nonces(), nonces, "left {left}");
        let statuses = script.statuses.lock().unwrap();
        assert_eq!(
            statuses[0],
            ("http://node.invalid:8600".into(), format!("{:064x}", 6_000))
        );
        assert_eq!(statuses.len(), if left { 1 } else { 3 }, "left {left}");
        let configs = machine.configs.lock().unwrap();
        assert_eq!(configs.len(), usize::from(left), "left {left}");
    }
}

#[tokio::test(start_paused = true)]
async fn p2_nonce_replay_is_sent_again_at_the_first_newer_block() {
    // Without a newer block it is not sent again; with one, at once.
    for (step_ms, nonces) in [(0, vec![5_000]), (1_000, vec![6_000, 7_000])] {
        let reads = vec![vec![ours("203.0.113.7")], vec![], vec![], vec![]];
        let script = Script {
            step_ms,
            untaken: 1.into(),
            ..script(reads, vec![vec![collateral(WALLET, 0x03, 300)]])
        };
        let (script, _, error) = run_on(script, Machine::default()).await;
        assert_eq!(error, "the script has no more events");
        assert_eq!(script.nonces(), nonces, "step {step_ms}");
    }
}

/// P19: a send without the node's answer is not a refusal: it is not sent again with a new nonce at
/// the next block, and its executed outcome decides it.
#[tokio::test(start_paused = true)]
async fn p19_a_send_without_the_nodes_answer_is_not_sent_again() {
    let reads = vec![vec![ours("203.0.113.7")], vec![], vec![], vec![]];
    let script = Script {
        step_ms: 1_000,
        unanswered: 1.into(),
        ..script(reads, vec![vec![collateral(WALLET, 0x03, 300)]])
    };
    let (script, _, _) = run_on(script, Machine::default()).await;
    assert_eq!(script.nonces(), [6_000]);
}

/// P2, P19: an outage of the miner's API or of the vendor is tried again after a growing pause, while
/// the chain is read on; a definitive refusal ends the client with its reason.
#[tokio::test(start_paused = true)]
async fn p19_an_outage_passes_and_a_definitive_refusal_ends_the_client() {
    /// A vendor whose first answer is a 429.
    struct Busy(AtomicU64);
    #[async_trait]
    impl Vendor for Busy {
        async fn collateral(&self, _: &EvidenceEnvelope) -> Result<Collateral, Failure> {
            match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => Err(Failure::of(
                    reqwest::StatusCode::TOO_MANY_REQUESTS,
                    "429".into(),
                )),
                _ => Ok(fixture(SNP_CALL).submission.collateral),
            }
        }
    }
    let outage = || Failure::Transient("no connection".into());
    let reads = || vec![vec![ours("203.0.113.7")], vec![], vec![], vec![]];
    // Two outages of `/v1/attest`, one of the vendor: pauses of 1, 2 and 1 s.
    let (script, machine) = (script(reads(), vec![]), Machine::default());
    machine
        .failures
        .lock()
        .unwrap()
        .extend([outage(), outage()]);
    let (started, vendor) = (Instant::now(), Busy(0.into()));
    let Err(error) = run_with(&script, &machine, &vendor, &seller(), CollateralInput::Raw).await;
    assert_eq!(error, "the script has no more events");
    assert_eq!(started.elapsed().as_secs(), 4);
    assert_eq!(machine.configs.lock().unwrap().len(), 1);
    // `config` meets an outage, then a refusal.
    struct Refusing(Machine);
    #[async_trait]
    impl Miner for Refusing {
        async fn attest(&self, api: SocketAddr, nonce: [u8; 32]) -> Result<Option<Value>, Failure> {
            let failures = std::mem::take(&mut *self.0.failures.lock().unwrap());
            let evidence = self.0.attest(api, nonce).await;
            *self.0.failures.lock().unwrap() = failures;
            evidence
        }
        async fn config(&self, api: SocketAddr, config: &[u8]) -> Result<(), Failure> {
            self.0.config(api, config).await
        }
    }
    let machine = Refusing(Machine::default());
    let failures = [outage(), Failure::Final("400 malformed".into())];
    machine.0.failures.lock().unwrap().extend(failures);
    let script = self::script(reads(), vec![]);
    let Err(error) = run_with(&script, &machine, &Fixed, &seller(), CollateralInput::Raw).await;
    assert_eq!(error, "400 malformed");
}

/// V4: a seller wallet above the attachment but below the full cost would send nothing and emit nothing, so
/// the client sends the call only once the wallet holds them.
#[tokio::test(start_paused = true)]
async fn v4_the_call_waits_for_the_wallets_funds() {
    let script = Script {
        step_ms: 1_000,
        wallet_funding: Some((4, 110_000_000_000, 900_000_000_000)),
        ..script(
            vec![vec![ours("203.0.113.7")], vec![], vec![], vec![], vec![]],
            vec![vec![collateral(WALLET, 0x02, 200)]],
        )
    };
    let (script, machine, _) = run_on(script, Machine::default()).await;
    // The funds arrive with the fourth read, whose block time is 8 s.
    assert_eq!(script.nonces(), [8_000]);
    let configs = machine.configs.lock().unwrap();
    assert_eq!(*configs, [config("203.0.113.7", ADDRESS, 0x02)]);
}

/// V4, P2: a read of the wallet's funds without an answer is repeated with the next chain read; the
/// client's duty goes on.
#[tokio::test]
async fn v4_the_call_waits_for_the_read_of_the_wallets_funds() {
    let script = Script {
        step_ms: 1_000,
        unread: 2.into(),
        ..script(
            vec![vec![ours("203.0.113.7")], vec![], vec![], vec![], vec![]],
            vec![vec![collateral(WALLET, 0x02, 200)]],
        )
    };
    let (script, machine, error) = run_on(script, Machine::default()).await;
    assert_eq!(error, "the script has no more events");
    // The third read of the funds follows the fourth chain read, whose block time is 8 s.
    assert_eq!(script.nonces(), [8_000]);
    let configs = machine.configs.lock().unwrap();
    assert_eq!(*configs, [config("203.0.113.7", ADDRESS, 0x02)]);
}

/// M 3.1, 5.8: a failed read is repeated after 1 s, then 2 s, then 3 s; the client's duty goes on.
#[tokio::test(start_paused = true)]
async fn m5_8_a_failed_read_is_repeated_and_the_duty_goes_on() {
    let script = Script {
        failing: 3.into(),
        ..script(
            vec![vec![ours("203.0.113.7")], vec![]],
            vec![vec![collateral(WALLET, 0x02, 200)]],
        )
    };
    let started = Instant::now();
    let (_, machine, error) = run_on(script, Machine::default()).await;
    assert_eq!(error, "the script has no more events");
    assert_eq!(started.elapsed().as_secs(), 6);
    let configs = machine.configs.lock().unwrap();
    assert_eq!(*configs, [config("203.0.113.7", ADDRESS, 0x02)]);
}

/// A wallet that executes only a nonce above the last one it executed (W1), a seller program that
/// sends one call a block, signed 100 ms before that block (P13), and a vendor fetch during which
/// six blocks pass.
#[derive(Default)]
struct World {
    now: u64,
    accepted: u64,
    queue: Vec<Event>,
    sends: Vec<(u64, bool)>,
}
impl World {
    fn block(&mut self) {
        self.now += 330;
        let signed = self.now - 100;
        if signed > self.accepted {
            self.accepted = signed;
            self.queue.push(wallet_sent(WALLET, signed));
        }
    }
}
struct Busy(Arc<Mutex<World>>, Notify);
impl Scripted for Busy {
    fn ended(&self) -> &Notify {
        &self.1
    }
}
#[async_trait]
impl Chain for Busy {
    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        Ok(([0x77; 32], Some([0x55; 32])))
    }
    fn wallet_public_key(&self, _: &[u8]) -> Result<[u8; 32], String> {
        Ok([0x55; 32])
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        if self.0.lock().unwrap().now > 400_000 {
            self.1.notify_one();
            return std::future::pending().await;
        }
        let mut world = self.0.lock().unwrap();
        world.block();
        Ok(ChainUpdate {
            events: std::mem::take(&mut world.queue),
            block_time_ms: world.now,
        })
    }
    async fn wallet_send(
        &self,
        _: &[u8],
        nonce: u64,
        _: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        let mut world = self.0.lock().unwrap();
        let executed = nonce > world.accepted;
        if executed {
            world.accepted = nonce;
            world.queue.push(wallet_sent(WALLET, nonce));
            world.queue.push(collateral(WALLET, 0x03, 300));
        }
        world.sends.push((nonce, executed));
        Ok(())
    }
}
struct Slow(Arc<Mutex<World>>);
#[async_trait]
impl Vendor for Slow {
    async fn collateral(&self, _: &EvidenceEnvelope) -> Result<Collateral, Failure> {
        let mut world = self.0.lock().unwrap();
        for _ in 0..6 {
            world.block();
        }
        Ok(fixture(SNP_CALL).submission.collateral)
    }
}

#[tokio::test(start_paused = true)]
async fn w1_p13_the_nonce_is_of_a_read_after_the_vendor_fetch_while_the_seller_program_sends() {
    let world = Arc::new(Mutex::new(World {
        now: 5_000,
        queue: vec![ours("203.0.113.7")],
        ..World::default()
    }));
    let Err(error) = run(
        &Busy(world.clone(), Notify::new()),
        &Machine::default(),
        &Slow(world.clone()),
        &seller(),
    )
    .await;
    assert_eq!(error, "the script has no more events");
    // The read right before the nonce brings the block of 7.64 s and the seller program's sends up to
    // 7.54 s: the first send is executed.
    assert_eq!(world.lock().unwrap().sends, [(7_640, true)]);
}

#[test]
fn w6_the_attempt_summaries_of_the_owners_order_are_log_lines() {
    let result = |source, order, wallet, operator, kind: u64, code: &[u8]| {
        let mut data = of_order(order, wallet, operator);
        let mut padded = [0; 32];
        padded[..code.len()].copy_from_slice(code);
        let fields = json!({"attempt":2,"kind":kind,"step":3,"code":hex::encode(padded),
            "machine_id_sha256":hex::encode([1; 32]),"image_id_sha256":hex::encode([2; 32]),
            "answer_sha256":hex::encode([3; 32]),"failed_ids":""});
        data.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        event(source, "deploy.result", data)
    };
    let seller = seller();
    let failure = result(NITRO, ORDER, WALLET, OPERATOR, 1, b"provider_error");
    let line = "deploy.result order=7 attempt=2 kind=1 step=3 code=provider_error";
    assert_eq!(seller.summary(&failure).as_deref(), Some(line));
    let success = result(NITRO, ORDER, WALLET, OPERATOR, 0, b"");
    let line = "deploy.result order=7 attempt=2 kind=0 step=3 code=";
    assert_eq!(seller.summary(&success).as_deref(), Some(line));
    for other in [
        result(OTHER, ORDER, WALLET, OPERATOR, 1, b"provider_error"),
        result(NITRO, ORDER + 1, WALLET, OPERATOR, 1, b"provider_error"),
        result(NITRO, ORDER, OTHER, OPERATOR, 1, b"provider_error"),
        result(NITRO, ORDER, WALLET, [0x5b; 32], 1, b"provider_error"),
        ours("203.0.113.7"),
    ] {
        assert_eq!(seller.summary(&other), None, "{}", other.name);
    }
}

#[test]
fn t22_4_the_kds_request_is_refused_for_a_masked_or_a_non_concrete_chip() {
    let milan = AttestationReport::from_bytes(SNP_REPORT).unwrap();
    let path = format!("/vcek/v1/Milan/{CHIP}?{TCB}");
    assert_eq!(vendor::vcek_path(&milan), Ok(("Milan", path)));
    let refused = |change: &dyn Fn(&mut AttestationReport)| {
        let mut report = milan;
        change(&mut report);
        vendor::vcek_path(&report).unwrap_err()
    };
    let concrete = "the SNP report has no concrete chip identity";
    assert_eq!(
        refused(&|report| report.key_info = KeyInfo::from(1 << 1)),
        concrete
    );
    assert_eq!(refused(&|report| report.chip_id = [0; 64]), concrete);
    assert_eq!(
        refused(&|report| report.version = 6),
        "the SNP report version 6 is not supported"
    );
    // Turin: the first eight bytes of the chip id, the other 56 zero, and the FMC.
    let mut turin = milan;
    (turin.cpuid_fam_id, turin.cpuid_mod_id) = (Some(0x1a), Some(0x02));
    turin.reported_tcb.fmc = Some(9);
    turin.chip_id = [0; 64];
    turin.chip_id[..8].copy_from_slice(&[0x11; 8]);
    let path = format!("/vcek/v1/Turin/1111111111111111?{TCB}&fmcSPL=9");
    assert_eq!(vendor::vcek_path(&turin), Ok(("Turin", path)));
    turin.chip_id[8] = 1;
    assert_eq!(vendor::vcek_path(&turin).unwrap_err(), concrete);
}

#[test]
fn t9_3_the_evidence_is_a_200_and_the_miner_is_not_ready_with_503_not_ready() {
    use reqwest::StatusCode;
    let ok = operator::attested(StatusCode::OK, br#"{"v":1}"#);
    assert_eq!(ok, Ok(Some(json!({"v":1}))));
    let not_ready = br#"{"error":{"code":"not_ready","message":"not ready"}}"#;
    assert_eq!(
        operator::attested(StatusCode::SERVICE_UNAVAILABLE, not_ready),
        Ok(None)
    );
    let unavailable = br#"{"error":{"code":"attestation_unavailable","message":"busy"}}"#;
    let error = operator::attested(StatusCode::SERVICE_UNAVAILABLE, unavailable).unwrap_err();
    let text = "POST /v1/attest answered 503 Service Unavailable";
    assert_eq!(error, Failure::Transient(text.into()));
    let refused = operator::attested(StatusCode::BAD_REQUEST, b"{}").unwrap_err();
    let text = "POST /v1/attest answered 400 Bad Request";
    assert_eq!(refused, Failure::Final(text.into()));
    let cut = operator::attested(StatusCode::OK, b"not json");
    assert!(matches!(cut, Err(Failure::Transient(_))));
}

#[tokio::test]
async fn t9_the_operator_api_is_https_at_the_machines_address() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let operator = Operator::new(key, [2; 32], [9; 32], [3; 32], 1).unwrap();
    let api: SocketAddr = "[::1]:1024".parse().unwrap();
    let error = operator.attest(api, [0; 32]).await.unwrap_err();
    let text = "https://[::1]:1024/v1/attest is unavailable";
    assert_eq!(error, Failure::Transient(text.into()));
    let error = operator.config(api, b"{}").await.unwrap_err();
    let text = "https://[::1]:1024/v1/secrets is unavailable";
    assert_eq!(error, Failure::Transient(text.into()));
}

#[tokio::test]
async fn v10_the_vendors_are_their_fixed_origins_over_https_only() {
    let vendor = ChipVendor::new().unwrap();
    let origins = [
        "https://kdsintf.amd.com",
        "https://api.trustedservices.intel.com",
        "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
    ];
    assert_eq!(vendor::origins(&vendor), origins);
    // Its client sends no request to a plain HTTP origin.
    let (base, asked) = origin(vec![]).await;
    let plain = vendor::recorded(https_client().build().unwrap(), &base);
    let error = plain
        .collateral(&fixture(SNP_CALL).submission.evidence)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Failure::Transient(text) if text.ends_with(" is unavailable")),
        "{error:?}"
    );
    assert!(asked.lock().unwrap().is_empty());
}

/// A recorded answer: its path and query, its headers and its body.
type Answer = (String, Vec<(&'static str, String)>, Vec<u8>);

/// A vendor origin that answers the recorded paths with their headers and bodies, and logs each
/// path asked.
async fn origin(answers: Vec<Answer>) -> (String, Arc<Mutex<Vec<String>>>) {
    scripted_origin(answers, false).await
}

pub(crate) async fn scripted_origin(
    answers: Vec<Answer>,
    busy_once: bool,
) -> (String, Arc<Mutex<Vec<String>>>) {
    use axum::{body::Body, http::Uri, response::Response};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let answers = Arc::new(answers);
    let app = axum::Router::new().fallback(move |uri: Uri| {
        let (log, answers) = (log.clone(), answers.clone());
        async move {
            let path = uri.path_and_query().unwrap().to_string();
            let first = {
                let mut requests = log.lock().unwrap();
                requests.push(path.clone());
                requests.len() == 1
            };
            if first && busy_once {
                return Response::builder().status(429).body(Body::empty()).unwrap();
            }
            let mut response = Response::builder();
            let Some((_, headers, body)) = answers.iter().find(|answer| answer.0 == path) else {
                return response.status(404).body(Body::empty()).unwrap();
            };
            for (name, value) in headers {
                response = response.header(*name, value);
            }
            response.body(Body::from(body.clone())).unwrap()
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, asked)
}

fn plain() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

fn pem(der: &[u8]) -> String {
    pem::encode(&pem::Pem::new("CERTIFICATE", der.to_vec()))
}

pub(crate) fn milan() -> (CollateralPreparationCall, String, Vec<Answer>) {
    let call = fixture(SNP_CALL);
    let Collateral::Snp(recorded) = &call.submission.collateral else {
        panic!("the fixture's collateral is SNP")
    };
    let vcek = format!("/vcek/v1/Milan/{CHIP}?{TCB}");
    let chain = pem(&recorded.intermediate_der) + &pem(&recorded.ark_der);
    let answers = vec![
        (vcek.clone(), vec![], recorded.vek_der.clone()),
        (
            "/vcek/v1/Milan/cert_chain".into(),
            vec![],
            chain.into_bytes(),
        ),
        (
            "/vcek/v1/Milan/crl".into(),
            vec![],
            recorded.crls_der[0].clone(),
        ),
    ];
    (call, vcek, answers)
}

#[tokio::test]
async fn v10_amd_kds_gives_the_snp_collateral_that_the_core_prepares() {
    let (call, vcek, answers) = milan();
    let (base, asked) = origin(answers).await;
    let state = std::env::temp_dir().join(format!("vcek-{}", std::process::id()));
    std::fs::create_dir(&state).unwrap();
    let vendor = vendor::recorded(plain(), &base).with_state(&state);
    let collateral = vendor.collateral(&call.submission.evidence).await.unwrap();
    assert_eq!(
        *asked.lock().unwrap(),
        [
            vcek.as_str(),
            "/vcek/v1/Milan/cert_chain",
            "/vcek/v1/Milan/crl"
        ]
    );
    let expected = serde_json::to_value(&call.submission.collateral).unwrap();
    assert_eq!(serde_json::to_value(&collateral).unwrap(), expected);
    // KDS refuses a chip's VCEK that is asked again within seconds (429), so a connection and its
    // collateral duty ask for it once. The CRL is read anew.
    asked.lock().unwrap().clear();
    let restarted = vendor::recorded(plain(), &base).with_state(&state);
    let again = restarted
        .collateral(&call.submission.evidence)
        .await
        .unwrap();
    std::fs::remove_dir_all(state).unwrap();
    assert_eq!(
        *asked.lock().unwrap(),
        ["/vcek/v1/Milan/cert_chain", "/vcek/v1/Milan/crl"]
    );
    assert_eq!(serde_json::to_value(&again).unwrap(), expected);
    prepare_collateral(
        &call.submission.evidence,
        &collateral,
        &call.policy,
        SNP_NOW,
    )
    .unwrap();
}

/// The SNP fixture's report as one of a Genoa chip signed with key `key`, in the miner's container
/// of T §7.1 with `cert_chain`.
fn genoa_evidence(key: u32, cert_chain: Vec<Vec<u8>>) -> EvidenceEnvelope {
    let mut report = AttestationReport::from_bytes(SNP_REPORT).unwrap();
    report.key_info = KeyInfo::from(key << 2);
    (report.cpuid_fam_id, report.cpuid_mod_id) = (Some(0x19), Some(0x11));
    let (report, report_data) = (report.to_bytes().unwrap().to_vec(), vec![0u8; 64]);
    // Typed: a `serde_json::Value` number encodes differently when another
    // crate enables serde_json's `arbitrary_precision` feature.
    #[derive(serde::Serialize)]
    struct Kind<T> {
        kind: &'static str,
        data: T,
    }
    #[derive(serde::Serialize)]
    struct Snp {
        report: Vec<u8>,
        cert_chain: Vec<Vec<u8>>,
        mr_config: &'static str,
    }
    #[derive(serde::Serialize)]
    struct Uki {
        report_data: Vec<u8>,
    }
    #[derive(serde::Serialize)]
    struct Attestation {
        version: u8,
        platform: Kind<Snp>,
        stack: Kind<Uki>,
    }
    let attestation = Attestation {
        version: 1,
        platform: Kind {
            kind: "sev-snp",
            data: Snp {
                report,
                cert_chain,
                mr_config: "{}",
            },
        },
        stack: Kind {
            kind: "uki",
            data: Uki { report_data },
        },
    };
    EvidenceEnvelope {
        v: 1,
        nonce: [0x5a; 32],
        key_manifest: vec![],
        attestation: rmp_serde::to_vec_named(&attestation).unwrap(),
    }
}

#[tokio::test]
async fn p2_amd_kds_gives_the_vlek_collateral_with_the_hosts_vlek_that_the_core_prepares() {
    // The core authenticates ARK -> ASVK -> VLEK under a VLEK row of the synthetic ARK.
    let mut policy = fixture(SNP_CALL).policy;
    policy.snp.platforms.truncate(1);
    let row = &mut policy.snp.platforms[0];
    (row.product, row.key_type) = (SnpProduct::Genoa, SnpKeyType::Vlek);
    row.ark_sha256 = Sha256::digest(VLEK_ARK).into();
    // T §7.1, rule 75b8a38c. Only the leaf signature changes. Its bytes
    // must reach the verifier through the seller's collateral resolver.
    let mut damaged = VLEK.to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    for leaf in [VLEK, damaged.as_slice()] {
        let evidence = genoa_evidence(1, vec![leaf.to_vec()]);
        let chain = pem(VLEK_ASVK) + &pem(VLEK_ARK);
        let answers = vec![
            (
                "/vlek/v1/Genoa/cert_chain".into(),
                vec![],
                chain.into_bytes(),
            ),
            ("/vlek/v1/Genoa/crl".into(), vec![], VLEK_CRL.to_vec()),
        ];
        let (base, asked) = origin(answers).await;
        let vendor = vendor::recorded(plain(), &base);
        let collateral = vendor.collateral(&evidence).await.unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            ["/vlek/v1/Genoa/cert_chain", "/vlek/v1/Genoa/crl"]
        );
        let expected = Collateral::Snp(SnpCollateral {
            ark_der: VLEK_ARK.to_vec(),
            intermediate_der: VLEK_ASVK.to_vec(),
            vek_der: leaf.to_vec(),
            crls_der: vec![VLEK_CRL.to_vec()],
        });
        assert_eq!(
            serde_json::to_value(&collateral).unwrap(),
            serde_json::to_value(&expected).unwrap(),
            "75b8a38c: seller uses the host leaf"
        );
        let result = prepare_collateral(&evidence, &collateral, &policy, VLEK_NOW);
        if leaf == VLEK {
            result.unwrap();
        } else {
            assert_eq!(
                result.err(),
                Some(tee_miner_verifier::VerifyError::InvalidSnpEvidence),
                "75b8a38c: refuse a forged VLEK signature"
            );
        }
    }
}

#[tokio::test]
async fn t7_1_the_vlek_is_the_one_entry_of_cert_chain_and_no_other_report_gets_a_fetch() {
    let (base, asked) = origin(vec![]).await;
    let vendor = vendor::recorded(plain(), &base);
    for cert_chain in [vec![], vec![VLEK.to_vec(), VLEK.to_vec()]] {
        let error = vendor
            .collateral(&genoa_evidence(1, cert_chain))
            .await
            .unwrap_err();
        assert_eq!(
            error,
            "the evidence has no VLEK certificate of its host".into()
        );
    }
    // A report that neither a VCEK nor a VLEK signs.
    let error = vendor
        .collateral(&genoa_evidence(7, vec![]))
        .await
        .unwrap_err();
    assert_eq!(
        error,
        "the SNP report is signed with key 7, neither a VCEK nor a VLEK".into()
    );
    assert!(asked.lock().unwrap().is_empty());
}

/// The TDX fixture and the answers of Intel PCS to its four requests.
fn intel() -> (CollateralPreparationCall, Vec<Answer>) {
    let call = fixture(TDX_CALL);
    let Collateral::Tdx(recorded) = &call.submission.collateral else {
        panic!("the fixture's collateral is TDX")
    };
    let encoded = |chain: &str| {
        percent_encoding::utf8_percent_encode(chain, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let signed = |name: &str, body: &str, signature: &[u8]| {
        format!(
            r#"{{"{name}":{body},"signature":"{}"}}"#,
            hex::encode(signature)
        )
        .into_bytes()
    };
    // The fixture's PCK CRL is that of the platform CA, and its TCB info of FMSPC 90C06F000000.
    let crl = "/sgx/certification/v4/pckcrl?ca=platform&encoding=der";
    let tcb = "/tdx/certification/v4/tcb?fmspc=90C06F000000";
    let qe = "/tdx/certification/v4/qe/identity";
    let answers = vec![
        (
            crl.into(),
            vec![(
                "SGX-PCK-CRL-Issuer-Chain",
                encoded(&recorded.pck_crl_issuer_chain),
            )],
            recorded.pck_crl.clone(),
        ),
        (
            tcb.into(),
            vec![(
                "TCB-Info-Issuer-Chain",
                encoded(&recorded.tcb_info_issuer_chain),
            )],
            signed("tcbInfo", &recorded.tcb_info, &recorded.tcb_info_signature),
        ),
        (
            qe.into(),
            vec![(
                "SGX-Enclave-Identity-Issuer-Chain",
                encoded(&recorded.qe_identity_issuer_chain),
            )],
            signed(
                "enclaveIdentity",
                &recorded.qe_identity,
                &recorded.qe_identity_signature,
            ),
        ),
        (
            "/IntelSGXRootCA.der".into(),
            vec![],
            recorded.root_ca_crl.clone(),
        ),
    ];
    (call, answers)
}

/// P2, P19: whichever request to a vendor gets no answer, a cut one or the page of a front, the
/// outcome is unknown and the next try gives the collateral; no such page is kept as the VCEK.
#[tokio::test]
async fn p19_a_vendor_request_without_an_answer_is_asked_again() {
    use axum::{body::Body, http::Uri, response::Response};
    let (snp, _, kds) = milan();
    let (tdx, pcs) = intel();
    for (platform, call, answers) in [("snp", snp, kds), ("tdx", tdx, pcs)] {
        for number in 0..answers.len() {
            for fault in ["502", "429", "page", "cut", "broken"] {
                let answers = answers.clone();
                let asked = AtomicU64::new(0);
                let asked = Arc::new(asked);
                let app = axum::Router::new().fallback(move |uri: Uri| {
                    let at = asked.fetch_add(1, Ordering::SeqCst) as usize;
                    let path = uri.path_and_query().unwrap().to_string();
                    let answer = answers.iter().find(|answer| answer.0 == path).cloned();
                    async move {
                        let (_, headers, body) = answer.unwrap();
                        let mut response = Response::builder();
                        match (at == number, fault) {
                            (true, "502" | "429") => response = response.status(fault),
                            (true, "page") => {}
                            (true, "broken") => panic!("the connection breaks off"),
                            (lost, _) => {
                                for (name, value) in headers {
                                    response = response.header(name, value);
                                }
                                let length = if lost { body.len() / 2 } else { body.len() };
                                let body = Body::from(body[..length].to_vec());
                                return response.body(body).unwrap();
                            }
                        }
                        response.body(Body::from("<html>front</html>")).unwrap()
                    }
                });
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let base = format!("http://{}", listener.local_addr().unwrap());
                let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
                let name = format!("vendor-{}-{platform}-{number}-{fault}", std::process::id());
                let state = std::env::temp_dir().join(name);
                std::fs::create_dir(&state).unwrap();
                let vendor = || vendor::recorded(plain(), &base).with_state(&state);
                let evidence = &call.submission.evidence;
                let missed = vendor().collateral(evidence).await;
                assert!(
                    matches!(missed, Err(Failure::Transient(_))),
                    "{platform} {number} {fault}: {missed:?}"
                );
                let collateral = vendor().collateral(evidence).await;
                assert!(collateral.is_ok(), "{platform} {number} {fault}");
                std::fs::remove_dir_all(state).unwrap();
                server.abort();
            }
        }
    }
}

#[tokio::test]
async fn v10_intel_pcs_gives_the_tdx_collateral_with_the_quotes_pck_chain() {
    let (call, answers) = intel();
    let paths: Vec<_> = answers.iter().map(|answer| answer.0.clone()).collect();
    let Collateral::Tdx(recorded) = &call.submission.collateral else {
        panic!("the fixture's collateral is TDX")
    };
    let (base, asked) = origin(answers).await;
    let vendor = vendor::recorded(plain(), &base);
    let collateral = vendor.collateral(&call.submission.evidence).await.unwrap();
    assert_eq!(*asked.lock().unwrap(), paths);
    let Collateral::Tdx(fetched) = &collateral else {
        panic!("TDX collateral")
    };
    // V4: the chain that the quote carries.
    let chain = fetched.pck_certificate_chain.clone().unwrap();
    assert!(chain.starts_with("-----BEGIN CERTIFICATE-----"), "{chain}");
    let mut expected = recorded.clone();
    expected.pck_certificate_chain = Some(chain);
    assert_eq!(
        serde_json::to_value(&collateral).unwrap(),
        serde_json::to_value(Collateral::Tdx(expected)).unwrap()
    );
    prepare_collateral(
        &call.submission.evidence,
        &collateral,
        &call.policy,
        TDX_NOW,
    )
    .unwrap();
}

#[test]
fn v4_prepare_attachment_is_fixed_for_an_authenticated_snp_fixture() {
    let call = fixture(SNP_CALL);
    let (evidence, collateral) = (&call.submission.evidence, &call.submission.collateral);
    prepare_collateral(evidence, collateral, &call.policy, SNP_NOW).unwrap();
    let body = WalletCall {
        to: VERIFIER,
        method: PREPARE.into(),
        body: json!({"evidence": evidence, "collateral": collateral}),
        value: 0,
    }
    .send_body(0)
    .unwrap();
    assert_eq!(u32::from_le_bytes(body[76..80].try_into().unwrap()), 1);
    let attached = u128::from_le_bytes(body[84..100].try_into().unwrap());
    assert_eq!(attached, 100_000_000_000);
}

#[test]
fn the_buyer_port_skips_the_operator_in_the_independent_digest_interval() {
    let mut collision = false;
    for host in ["203.0.113.7", "203.0.113.8", "2001:db8::7"] {
        let ip = host.parse().unwrap();
        let address = |port| SocketAddr::new(ip, port);
        assert_eq!(buyer_address(address(8700)), address(8701));
        let mut sides = [false; 3];
        for port in (1024..=32767).filter(|p| *p != 8700) {
            let api = address(port);
            let mut input = b"tee-market/buyer-port\0".to_vec();
            input.extend_from_slice(api.to_string().as_bytes());
            let n = Sha256::digest(input)[..8]
                .iter()
                .fold(0u64, |v, b| v * 256 + u64::from(*b));
            let candidate = 1024 + (n % 31_743) as u16;
            let expected = address(if candidate < port {
                candidate
            } else {
                candidate + 1
            });
            assert_eq!(buyer_address(api), expected);
            assert!(expected.port() <= 32767);
            sides[match candidate.cmp(&port) {
                std::cmp::Ordering::Less => 0,
                std::cmp::Ordering::Equal => 1,
                std::cmp::Ordering::Greater => 2,
            }] = true;
        }
        assert!(sides[0] && sides[2]);
        collision |= sides[1];
    }
    assert!(collision);
}

#[test]
fn the_success_event_yields_its_endpoint_only_to_the_sellers_wallet_in_the_answer_domain() {
    for ip in ["203.0.113.7", "2001:db8::1"] {
        let endpoint = SocketAddr::new(ip.parse().unwrap(), 21_000);
        let delivery = success_at(NITRO, of_order(ORDER, WALLET, OPERATOR), WALLET, endpoint);
        let key = SigningKey::from_bytes(&seed(&seller().wallet_key).unwrap());
        let stranger = SigningKey::from_bytes(&[0x56; 32]);
        let sealed = hex::decode(delivery.data["address"].as_str().unwrap()).unwrap();
        assert_ne!(sealed, endpoint.to_string().as_bytes());
        assert_eq!(
            address::open(&key, address::ANSWER, &WALLET, &sealed),
            Some(endpoint)
        );
        assert_eq!(
            address::open(&stranger, address::ANSWER, &WALLET, &sealed),
            None
        );
        assert_eq!(address::open(&key, address::ANSWER, &OTHER, &sealed), None);
        assert_eq!(
            seller().machine(&key, &mut false, &delivery),
            Some(endpoint)
        );
        assert_eq!(seller().machine(&stranger, &mut false, &delivery), None);
    }
}

#[path = "../../../tests/tee-verifier/fixtures/genuine_v2.rs"]
mod capture;

#[test]
fn genuine_v2_milan_lookup() {
    let envelope: tee_miner_verifier::EvidenceEnvelope = serde_json::from_slice(include_bytes!(
        "../../../tests/tee-verifier/fixtures/snp-v2-2026-12-27/milan.json"
    ))
    .unwrap();
    let carrier: Value = rmp_serde::from_slice(&envelope.attestation).unwrap();
    let raw: Vec<u8> =
        serde_json::from_value(carrier["platform"]["data"]["report"].clone()).unwrap();
    let report = AttestationReport::from_bytes(&raw).unwrap();
    let policy = capture::turin().policy;
    assert_eq!(report.key_info.signing_key(), 0);
    assert_eq!(
        policy.snp.platforms[1].key_type,
        tee_miner_verifier::SnpKeyType::Vcek
    );
    assert_eq!(report.measurement, policy.snp.uki[1].measurement);
    assert!(tee_miner_verifier::snp_row_applies(
        &report,
        &policy.snp.platforms[1]
    ));
    assert_eq!(
        vendor::vcek_path(&report),
        Ok((
            "Milan",
            concat!(
                "/vcek/v1/Milan/79ed23fab538463616c5a43aec294b907f138fd1a227f1bee073351a15ec0e12",
                "5fd5a845c62c8eb50a45fc4705fe43aac9941c349f5c40e52df3e5160cebc830",
                "?blSPL=4&teeSPL=0&snpSPL=29&ucodeSPL=222"
            )
            .into()
        ))
    );
}

/// T §14 step 3. Replay the connect identity checks with the original challenge
/// and a scripted TLS peer. Only the issuer chain and CRL are served on loopback.
#[tokio::test]
async fn genuine_v2_seller() {
    use tee_miner_verifier::{verify_attestation, EvidenceEnvelope, VerificationContext};
    for (product, call, body, peer) in [
        (
            "Turin",
            capture::turin(),
            capture::ANSWER,
            "c5bb173b2eae34541f5634a6460ee779fe179ef45599456ba71f73a1527d4179",
        ),
        (
            "Milan",
            capture::milan(),
            capture::MILAN,
            "9e9339252d55e2e9b7bf1a86488a8dd49f23bde441fc525043f43e5be13dd57b",
        ),
    ] {
        let answer = crate::Answer {
            status: 200,
            body: body.to_vec(),
            spki_sha256: Some(hex::decode(peer).unwrap().try_into().unwrap()),
        };
        let value = operator::attested(reqwest::StatusCode::OK, &answer.body)
            .unwrap()
            .unwrap();
        let envelope: EvidenceEnvelope = serde_json::from_value(value).unwrap();
        let Collateral::Snp(snp) = &call.submission.collateral else {
            unreachable!()
        };
        let chain = pem(&snp.intermediate_der) + &pem(&snp.ark_der);
        let answers = vec![
            (
                format!("/vcek/v1/{product}/cert_chain"),
                vec![],
                chain.into_bytes(),
            ),
            (
                format!("/vcek/v1/{product}/crl"),
                vec![],
                snp.crls_der[0].clone(),
            ),
        ];
        let (base, asked) = origin(answers).await;
        let state = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/tee-verifier/fixtures/snp-v2-2026-12-27");
        let vendor = vendor::recorded(plain(), &base).with_state(&state);
        let collateral = vendor
            .collateral(&envelope)
            .await
            .expect("seller cache hit");
        assert_eq!(
            *asked.lock().unwrap(),
            [
                format!("/vcek/v1/{product}/cert_chain"),
                format!("/vcek/v1/{product}/crl")
            ]
        );
        let context = VerificationContext {
            now_seconds: u64::from(capture::RECORDED),
            expected_nonce: call.expected_nonce,
        };
        let verified = verify_attestation(&envelope, &collateral, &call.policy, &context)
            .expect("seller admission");
        let manifest: Value = serde_json::from_slice(&envelope.key_manifest).unwrap();
        assert_eq!(manifest["v"], 2);
        assert_eq!(sdk::hex32(&manifest["sign"]), Some(verified.miner_pubkey));
        assert_eq!(
            sdk::hex32(&manifest["tls_spki_sha256"]).unwrap(),
            answer.spki_sha256.unwrap(),
            "seller connection SPKI"
        );
        assert!(sdk::hex32(&manifest["kem"]).is_some());

        crate::sdk_tests::replay_connect(capture::RECORDED, Arc::new(vendor), answer, call.policy)
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn p2_a_permanent_node_refusal_reports_the_reason_once() {
    for queued in [false, true] {
        let reads = vec![vec![ours("203.0.113.7")], vec![], vec![], vec![]];
        let script = Script {
            step_ms: 1000,
            refusal: Some("AccountKeyNotAllowed"),
            untaken: u64::from(!queued).into(),
            queued: u64::from(queued).into(),
            left: queued,
            ..script(reads, vec![vec![collateral(WALLET, 0x03, 300)]])
        };
        let (script, _, error) = run_on(script, Machine::default()).await;
        assert_eq!(script.nonces(), vec![6000]);
        assert!(error.contains("AccountKeyNotAllowed"), "{error}");
    }
}

#[tokio::test(start_paused = true)]
async fn lost_prepare_requires_native_proof_after_expiry() {
    for proven in [false, true] {
        let reads = vec![vec![ours("203.0.113.7")], vec![], vec![], vec![]];
        let script = Script {
            step_ms: tee_seller::expire_at(0) * 1000 + 1000,
            lost: 1.into(),
            left: proven,
            ..script(reads, vec![vec![collateral(WALLET, 0x03, 3000)]])
        };
        let (script, _, _) = run_on(script, Machine::default()).await;
        assert_eq!(script.nonces().len(), if proven { 2 } else { 1 });
    }
}
