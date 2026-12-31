//! The buyer SDK facade over the one `Buyer` (`TEE_Market.md` C0-C11): startup over an injected
//! native transport, offer inspection, an explicit purchase with a direct or an automatic
//! selection and a manual or an automatic funding, calls, manual funding, the X6 package of a
//! request, close and shutdown. The default lazy call keeps the automatic selection and funding
//! unchanged.

use crate::{
    call, evidence, network::NetworkWallet, reserve, Allow, Buyer, Event, Fraction, Kept, Next,
    Offer, OfferId, Open, Operation, Reply, Sent, Sort, View, Wallet,
};
use rand_core::RngCore;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::File,
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc, Mutex},
    time::Duration,
};
use tee_market_api::{book_call_funding, economics, method, Rates};
use tee_miner_provider_api::{endpoint::market_model, form};
use tee_seller::{
    k1,
    network::{parse_wallet, NetworkChain, Start},
    Fees,
};
use tokio::task::JoinHandle;

pub use crate::usage::{Record, RecordedUsage, Usage};

/// U4: the miner release with which this program is published. The release step writes the file.
pub const RELEASE: &str = include_str!("../../miner-release").trim_ascii();
const _: () = assert!(
    RELEASE.len() == 64,
    "crates/miner-release holds no release id"
);

/// The words of a ready program for `Error::Outdated`.
pub const UPDATE: &str = "the network has retired the release of this program, so it buys nothing \
    more: update the program. Its open deals go on, and what they do not use comes back";

/// The inputs of `Buyer::start` besides the native transport.
pub struct Setup {
    /// The buyer Wallet (K1).
    pub address: [u8; 64],
    /// The parameters contract.
    pub parameters: [u8; 64],
    pub packages: k1::PackageIds,
    pub gosh: [u8; 32],
    pub fees: Fees,
    /// C9: the directory of the deals.
    pub disk: PathBuf,
}

/// The words of an amount for the user of a ready program: in SHELL and in its base units.
pub fn shell(units: u128) -> String {
    let shell = format!("{}.{:09}", units / 1_000_000_000, units % 1_000_000_000);
    let shell = shell.trim_end_matches('0').trim_end_matches('.');
    format!("{shell} SHELL ({units} units)")
}

/// The short name of the deal `stream`. The first half of its address is that of the model's Book.
pub fn short(stream: &str) -> &str {
    stream.get(64..72).unwrap_or(stream)
}

/// The JSON file of a ready buyer program: its places on this computer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The network inputs of the miner image: `network.json` and the files that it names.
    pub network_dir: PathBuf,
    /// The file of the buyer wallet's key. The wallet is deployed and holds SHELL.
    pub wallet_key: PathBuf,
    pub wallet_address: String,
    /// C9: the directory of the deals.
    pub state: PathBuf,
}

fn bind_state(disk: &Path, address: [u8; 64]) -> Result<(), String> {
    let binding = disk.join("wallet.address");
    let expected = hex::encode(address);
    match File::create_new(&binding) {
        Ok(mut file) => {
            use std::io::Write as _;
            file.write_all(expected.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.to_string()),
    }
    if std::fs::read_to_string(binding).map_err(|e| e.to_string())? != expected {
        return Err("buyer state belongs to another Wallet".into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn the_buyer_resumes_only_in_the_bound_directory() {
    let temp = tempfile::tempdir().unwrap();
    bind_state(temp.path(), [1; 64]).unwrap();
    assert!(bind_state(temp.path(), [2; 64]).is_err());
    bind_state(temp.path(), [1; 64]).unwrap();
}

impl Config {
    /// Reads the file and creates its `state`.
    pub fn read(path: &Path) -> Result<Self, String> {
        let failed = |error: std::io::Error| format!("{}: {error}", path.display());
        let file = std::fs::read(path).map_err(failed)?;
        let config: Self = serde_json::from_slice(&file).map_err(|error| error.to_string())?;
        std::fs::create_dir_all(&config.state).map_err(failed)?;
        Ok(config)
    }
}

/// A client on the network of its `Config`.
pub struct Opened {
    pub client: Client,
    pub chain: Arc<NetworkChain>,
    /// The time between two blocks.
    pub block: Duration,
}

/// The buyer client of one Wallet, with its one background reader (C11).
///
/// Dropping the client is its shutdown: it takes no further call, its background reader and
/// the package reads under it stop, and no deal is closed. The disk keeps each deal's keys,
/// request numbers and purchase mode (C9), so `Client::start` on the same disk resumes them.
pub struct Client {
    buyer: Arc<Buyer>,
    follow: JoinHandle<()>,
    /// The lock of `Client::open` on its state.
    _running: Option<File>,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.buyer.stop();
        self.follow.abort();
    }
}

/// How a purchase selects its offer.
pub enum Selection {
    /// C1: the default choice among the eligible offers.
    Auto,
    /// Exactly this offer with its terms, or a refusal.
    Direct(Box<OfferInfo>),
}

/// How a purchase funds its deal.
#[derive(Clone, Copy)]
pub enum Funding {
    /// C2, C10: the automatic target and top-up.
    Auto,
    /// The exact deal money of the order in SHELL base units; more only by `Client::fund`.
    Manual(u128),
}

/// C1 step 6: an offer's median over its answers of the last `RANK_WINDOW`, which the seller's TEE
/// signed and the Book published as `tee.request.closed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measured {
    /// The median, rounded down.
    pub median: u64,
    /// The number of the answers that it rests on.
    pub answers: u64,
}

/// A verified orderable offer of a model's canonical Book, as one read showed it.
#[derive(Clone)]
pub struct OfferInfo {
    pub model: String,
    pub seller_wallet: [u8; 64],
    /// The canonical provider endpoint.
    pub provider: String,
    /// Its prices per million tokens; the last row ends at the offered context length.
    pub rates: Rates,
    pub expires_at: u64,
    pub signed_at: u64,
    /// The deals that the offer can still open (B5).
    pub slots: u64,
    /// A verified protected listing; not a live qualification.
    pub protected: bool,
    /// The tokens per second; none without a measured answer.
    pub tokens_per_second: Option<Measured>,
    /// The milliseconds to the first token; none without a measured answer.
    pub first_token_ms: Option<Measured>,
    offer: Offer,
    /// The canonical Book of the read; a direct selection buys only from it.
    book: [u8; 64],
}

/// The offers of one read, with the block time of that read.
pub struct Offers {
    /// Whether this call obtained an authenticated Book view. The first listing of a model may be
    /// the view that the client has already read; `at` is its block time.
    pub available: bool,
    /// The block time, or zero when discovery was unavailable.
    pub at: u64,
    pub offers: Vec<OfferInfo>,
}

/// A purchased session: its local identity and its model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    id: String,
    model: String,
    /// C6, C7: a purchase's handle reaches only that purchase, never a C7 session that a later
    /// call opened under the same identity.
    purchased: bool,
}

impl Session {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn model(&self) -> &str {
        &self.model
    }
}

/// Where a session stands, by what the client holds and has read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// The session has an order or a deal, and the client has not read the chain since its start.
    Unread,
    /// An order has no outcome yet, or its deal is not ready yet. An order of `buy` that an earlier
    /// version of this SDK left at its end without a deal stays so: its outcome cannot be read.
    Ordering,
    /// The session's deal takes calls.
    Open {
        stream: [u8; 64],
        /// The prices per million tokens that the deal keeps.
        rates: Rates,
        /// The deal's money in SHELL base units that neither its requests without an outcome nor its
        /// close need, by the last balance that the background read; none before that read.
        free: Option<u128>,
    },
    /// The deal takes no new call; what it does not spend returns to the Wallet at its end. The
    /// seller ends it with its last bill, as soon as its running answers have ended. If the seller
    /// is silent for more than 20 minutes, the client ends it.
    Closing { stream: [u8; 64], rates: Rates },
    /// The session has no order and no deal: its deals ended, or none ever opened.
    Ended,
}

impl SessionState {
    /// The state of a session with several deals is the one with the highest rank.
    fn rank(&self) -> u8 {
        match self {
            Self::Ended => 0,
            Self::Closing { .. } => 1,
            Self::Ordering | Self::Unread => 2,
            Self::Open { .. } => 3,
        }
    }
}

/// C8: the reference of a request that went out: its deal's stream and its request number. A
/// request of a replacement deal has the replacement's stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub stream: [u8; 64],
    pub n: u64,
}

/// X6.2: what the client holds of a request's protected package. It is no native finality and
/// no payment status.
#[derive(Debug, PartialEq, Eq)]
pub enum Receipt {
    /// No package of the request is held or awaited: an ordinary request, or a request that this
    /// client does not follow.
    NotApplicable,
    /// Not read or not served yet: not verified.
    Pending,
    /// Missing or invalid: never verified evidence; its deal takes no new work.
    Incomplete,
    /// The complete original package, verified and stored before its acknowledgement.
    Kept(Vec<u8>),
}

/// C0: the answer of a call.
pub enum Answer {
    /// The collected answer or a provider or application error, with its status.
    Json(u16, Value),
    /// The event stream that the call asked for.
    Stream(Stream),
}

/// C0: an event stream, from its start.
pub struct Stream {
    head: Option<Vec<u8>>,
    rest: reqwest::Response,
}

impl Stream {
    /// What the bytes are, as the provider named it.
    pub fn content_type(&self) -> Option<&str> {
        let value = self.rest.headers().get("content-type")?;
        value.to_str().ok()
    }

    /// The next bytes of the stream; none at its end.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if let Some(head) = self.head.take() {
            return Ok(Some(head));
        }
        let chunk = self.rest.chunk().await.map_err(|_| Error::Transport)?;
        Ok(chunk.map(|bytes| bytes.to_vec()))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// A malformed call, a model or session conflict, a zero amount, an amount that with the
    /// Book's tariff exceeds u128 or a funding of a deal that is not manually funded.
    Invalid,
    /// No live purchased session of this handle.
    UnknownSession,
    /// No eligible offer for an automatic selection. `NetworkChain::verifier_error` then names the
    /// verifier code without which the protected offers (X6) were refused.
    NoOffer,
    /// The directly selected offer is not orderable with its terms; nothing else is bought.
    Unavailable,
    /// The manual deal money is below the B4 minimum of the offer.
    Insufficient { minimum: u128 },
    /// The Book refused the order with this status (`TEE_Market.md` §3.2), for example 1301 for an
    /// offer that left the Book meanwhile; the order's money returned to the Wallet.
    Refused(u32),
    /// The Wallet's authenticated balance does not hold what the order or `next` takes with its
    /// fees, so it did not go out: nothing is spent and nothing is open. Both are in SHELL base
    /// units. A new try can succeed once the Wallet holds more than `needed`, which grows with the
    /// Wallet's storage rent.
    NoFunds { needed: u128, balance: u128 },
    /// The order or `next` was refused or never went out (`NetworkChain::send_error` may say why),
    /// or its deal failed C2 or X6. An order that the Book refused is `Refused`, and one that the
    /// Wallet cannot pay is `NoFunds`.
    Failed,
    /// U4: the miner release of this program is retired, so no order and no `next` goes out any more:
    /// update the program. Requests on open deals, closing and the return of money go on.
    Outdated,
    /// An earlier `next` of this deal has no outcome yet.
    Pending,
    /// The deal is closing.
    Closed,
    /// C4: no seller answered; the request that went out, if one did, has an unknown outcome.
    NoAnswer(Option<Request>),
    /// A required network read was unavailable.
    Transport,
}

impl Client {
    /// The buyer client over the native transport `transport`: it recovers the deals on its disk
    /// (C9) and follows the chain in the background (C11). A custom transport supplies
    /// authenticated Init openings through `Wallet::initialized_stream` for compact purchases.
    pub async fn start(transport: Arc<dyn Wallet>, setup: Setup) -> Self {
        let Setup {
            address,
            parameters,
            packages,
            gosh,
            fees,
            disk,
        } = setup;
        // U4: from the first read on, the view has the retirements of K3.
        transport.follow(k1::code_store(&packages, &gosh));
        let buyer = Buyer::start(transport, address, parameters, packages, gosh, fees, disk).await;
        *buyer.release.lock().unwrap() = Some(RELEASE.into());
        let follow = tokio::spawn(buyer.clone().follow());
        Client {
            buyer,
            follow,
            _running: None,
        }
    }

    /// K1, W1: local state follows the account across changes of signer.
    pub async fn connect(
        chain: Arc<NetworkChain>,
        key_file: PathBuf,
        address: [u8; 64],
        packages: k1::PackageIds,
        gosh: [u8; 32],
        fees: Fees,
        disk: PathBuf,
    ) -> Result<Self, String> {
        Self::connected(
            NetworkWallet::new(chain, key_file, address)?,
            address,
            packages,
            gosh,
            fees,
            disk,
        )
        .await
    }

    pub async fn connect_with_seed(
        chain: Arc<NetworkChain>,
        seed: &[u8; 32],
        address: [u8; 64],
        packages: k1::PackageIds,
        gosh: [u8; 32],
        fees: Fees,
        disk: PathBuf,
    ) -> Result<Self, String> {
        let transport = NetworkWallet::from_seed(chain, seed, address)?;
        Self::connected(transport, address, packages, gosh, fees, disk).await
    }

    async fn connected(
        transport: NetworkWallet,
        address: [u8; 64],
        packages: k1::PackageIds,
        gosh: [u8; 32],
        fees: Fees,
        disk: PathBuf,
    ) -> Result<Self, String> {
        std::fs::create_dir_all(&disk).map_err(|e| e.to_string())?;
        bind_state(&disk, address)?;
        let setup = Setup {
            address,
            parameters: k1::parameters(&packages, &gosh),
            packages,
            gosh,
            fees,
            disk,
        };
        Ok(Self::start(Arc::new(transport), setup).await)
    }

    /// `connect` with the inputs of `config`, once on its `state` at a time; the first read takes the
    /// Books of `models` too. A client that never `spends` only reads: it sends no message.
    pub async fn open(config: &Config, models: &[String], spends: bool) -> Result<Opened, String> {
        Self::open_with_deals(config, models, spends, &[]).await
    }

    /// `open` that also reads the whole history of these `deals`, by their Streams, of the Books of
    /// `models`. M 3.1: a deal that ended before the last `RANK_WINDOW` and is not on the disk any
    /// more has its results only in a view whose first read knows it.
    pub async fn open_with_deals(
        config: &Config,
        models: &[String],
        spends: bool,
        deals: &[[u8; 64]],
    ) -> Result<Opened, String> {
        let network = &config.network_dir;
        // C8: two programs on one state would give the same request number twice.
        let state = config.state.display();
        let running = File::create(config.state.join("running.lock"));
        let running = running.map_err(|error| format!("{state}: {error}"))?;
        if running.try_lock().is_err() {
            return Err(format!("another running program uses the state {state}"));
        }
        let start = Start::client(network)?;
        let (packages, gosh) = (start.settings.packages, start.settings.gosh);
        let block = Duration::from_millis(start.settings.block_production_ms);
        let methods = crate::read_methods(&config.state);
        let books: Vec<_> = models
            .iter()
            .map(|model| {
                let model = market_model(model);
                k1::book(
                    &packages,
                    &gosh,
                    model,
                    methods.get(model).copied().unwrap_or(0),
                )
            })
            .collect();
        let chain = NetworkChain::client(start.settings, &books, deals)?;
        let chain = Arc::new(chain);
        let address = parse_wallet(&config.wallet_address)?;
        let disk = config.state.clone();
        let transport = NetworkWallet::new(chain.clone(), config.wallet_key.clone(), address)?;
        if !spends {
            transport.close();
        }
        let mut client =
            Self::connected(transport, address, packages, gosh, start.fees, disk).await?;
        client._running = Some(running);
        Ok(Opened {
            client,
            chain,
            block,
        })
    }

    /// C1: buys `model` by the pricing `method` from now on, also after a restart: 0 tokens, 1
    /// pictures, 2 film time, 3 sound time, 4 characters, 5 film area, 6 run time, 7 requests. Each
    /// has its own Book. A model not named here is bought by tokens. One client buys a model in one
    /// way at a time: `Pending` while a deal or an order of the former one is open.
    pub fn price_by(&self, model: &str, method: u64) -> Result<(), Error> {
        if method >= tee_miner_provider_api::prices::METHODS {
            return Err(Error::Invalid);
        }
        match self.buyer.price_by(model, method) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::Pending),
            Err(_) => Err(Error::Transport),
        }
    }

    /// K1: the Book of `model` and of its pricing method.
    pub fn book(&self, model: &str) -> [u8; 64] {
        self.buyer.book(model)
    }

    /// W1: the current reason signing is paused, including revocation or a missing key file.
    pub fn signing_paused(&self) -> Option<String> {
        self.buyer.wallet.signer_status()
    }

    /// The Wallet's address and its authenticated SHELL balance; none when unknown.
    pub async fn wallet(&self) -> ([u8; 64], Option<u128>) {
        let address = self.buyer.address;
        (address, self.buyer.wallet.balance(address).await)
    }

    /// The chain as the client read it last (C11): the events of the wallet, of the Books in use
    /// and of the wallet's deals, among them the money and the costs of each deal.
    pub fn view(&self) -> Arc<View> {
        self.buyer.view.lock().unwrap().clone()
    }

    /// B14, C6: the Streams of the wallet's deals with the Book of `model` that did not start and
    /// whose money is not back in the wallet yet. The client claims it; a deal whose claim the Book
    /// refused for good is not among them.
    pub fn unreturned(&self, model: &str) -> Vec<[u8; 64]> {
        let (buyer, view) = (&self.buyer, self.view());
        let book = buyer.book(model);
        let events = view.events.iter().filter(|event| event.source == book);
        let opened = events.filter_map(|event| crate::opened_terms(book, event));
        let own = opened.filter(|terms| terms[128..192] == buyer.address);
        let streams = own.map(|terms| terms[..64].try_into().expect("S1 stream address"));
        let waits = streams.filter(|stream| {
            let named = |name| view.of_deal(book, *stream).any(|event| event.name == name);
            let refused = crate::read_reclaim(&buyer.disk, *stream)
                .is_some_and(|(_, _, refusal)| refusal.is_some());
            named("tee.stream.failed") && !named("tee.stream.reclaimed") && !refused
        });
        waits.collect()
    }

    /// For the user of a ready program: tells each payment into a deal, what came back from an ended
    /// one and each request whose certified tokens are others than the usage that the provider
    /// reported, as the client reads them from this call on, each new `trouble` that holds the
    /// client up, such as `NetworkChain::send_error`, and `UPDATE` once (U4). It looks once per
    /// `block` and never ends.
    pub fn news<'a>(
        &'a self,
        trouble: impl Fn() -> Option<String> + 'a,
        block: Duration,
        say: impl Fn(String) + 'a,
    ) -> impl std::future::Future<Output = ()> + 'a {
        let (mut last, mut told) = (self.view(), None);
        let mut since = last.now;
        let mut outdated = false;
        let own = |request: &Request| {
            let deals = self.buyer.deals.lock().unwrap();
            deals.iter().any(|deal| deal.deal.stream == request.stream)
        };
        let mut closed: Vec<Request> = Vec::new();
        async move {
            loop {
                tokio::time::sleep(block).await;
                let view = self.view();
                // The first read brings the past, and so does a later one that finds another Book.
                if since == 0 {
                    since = view.now;
                }
                let old: std::collections::BTreeSet<_> =
                    last.events.iter().map(|event| &event.id).collect();
                let new = view.events.iter().filter(|event| !old.contains(&event.id));
                for event in new.filter(|event| event.block_time >= since) {
                    let text = |name: &str| event.data[name].as_str().unwrap_or_default();
                    let money = |name: &str| text(name).parse().map_or("unknown".into(), shell);
                    match event.name.as_str() {
                        "tee.stream.refunded" => say(format!(
                            "deal {}: the top-up of {} was returned without funding the Stream",
                            short(&hex::encode(event.source)),
                            money("amount")
                        )),
                        "tee.stream.funded" => say(format!(
                            "deal {}: {} went in; this also cost {} for the Book and the network's \
                             fees",
                            short(&hex::encode(event.source)),
                            funding(&view, event).map_or_else(|| money("amount"), shell),
                            shell(funding_cost(&view, event))
                        )),
                        "tee.deal.ended" => say(format!(
                            "deal {}: ended, {} came back",
                            short(text("stream")),
                            money("refunded")
                        )),
                        "tee.request.closed" => {
                            let stream = crate::field(&event.data, "stream").try_into().ok();
                            let request = stream.zip(event.data["n"].as_u64());
                            let request = request.map(|(stream, n)| Request { stream, n });
                            closed.extend(request.filter(own));
                        }
                        _ => {}
                    }
                }
                closed.retain(|request| {
                    let Ok(Some(usage)) = self.usage(request) else {
                        // Its answer is not at its end yet, or had no usage.
                        return own(request);
                    };
                    if let Some([input, cached, output, write_short, write_long]) =
                        usage.certified.filter(|_| usage.differs())
                    {
                        say(format!(
                            "deal {}, request {}: the seller's TEE signed other tokens than the \
                             provider reported; signed: input {input} (cached {cached}, cache \
                             writes {write_short} short and {write_long} long), output {output}; \
                             reported {usage}",
                            short(&hex::encode(request.stream)),
                            request.n
                        ));
                    }
                    false
                });
                last = view;
                if !outdated && self.buyer.outdated(&last) {
                    outdated = true;
                    say(UPDATE.into());
                }
                let new = trouble();
                if new != told {
                    if let Some(reason) = &new {
                        say(format!("the network: {reason}"));
                    }
                    told = new;
                }
            }
        }
    }

    /// C1 step 6: the order of the automatic selection; none for the default choice.
    pub fn sort(&self, sort: Option<Sort>) {
        self.buyer.set_sort(sort);
    }

    /// C1 step 3: the application's minimum speed in tokens per second: an offer whose median is
    /// below it gets no new session while another offer is left; none for no minimum.
    pub fn minimum_speed(&self, minimum: Option<u64>) {
        *self.buyer.minimum_speed.lock().unwrap() = minimum;
    }

    /// C1 step 4: the application's typical request: its input tokens, how many of them the provider
    /// reads from its cache, writes to it for the short time and writes to it for the long time, and
    /// its output tokens. The automatic selection compares the offers by what exactly this request
    /// costs, and an offer whose context length cannot hold it is out as with `allow`; none for the
    /// market's `TYPICAL_REQUEST`, which leaves no offer out. `Invalid` for a request without an input
    /// token of none of the three kinds or without an output token.
    pub fn typical_request(&self, typical: Option<[u32; 5]>) -> Result<(), Error> {
        let typical = match typical {
            Some([input, cached, short, long, output]) => {
                let parts = [cached, short, long];
                let rest = parts.into_iter().try_fold(input, u32::checked_sub);
                let rest = rest.filter(|rest| *rest > 0 && output > 0);
                Some([rest.ok_or(Error::Invalid)?, cached, short, long, output])
            }
            None => None,
        };
        *self.buyer.typical.lock().unwrap() = typical;
        Ok(())
    }

    /// C1: the buyer's own filter of the offers it permits (endpoint, model, price, context), which
    /// every listing and choice applies before ranking, with no fallback to an excluded offer;
    /// none permits every offer.
    pub fn allow(&self, allow: Option<Allow>) {
        *self.buyer.allow.lock().unwrap() = allow;
    }

    /// C1, X6, GOSH Sandbox §5 `receipt_required`: a TEE-only choice: only protected offers on a
    /// live qualification, with no fallback to plain TLS.
    pub fn require_protected(&self, required: bool) {
        self.buyer.require_protected(required);
    }

    /// The verified orderable offers of `model`'s canonical Book. Nothing is bought.
    pub async fn offers(&self, model: &str) -> Offers {
        let model = market_model(model);
        let buyer = &self.buyer;
        let book = buyer.book(model);
        let view = if buyer.follow_book(book) {
            buyer.first_view(book).await
        } else {
            buyer.discovery_view().await
        };
        let Some(view) = view.filter(|_| !buyer.wallet.unserved(book)) else {
            return Offers {
                available: false,
                at: 0,
                offers: Vec::new(),
            };
        };
        let protected = buyer.protected.required.load(Ordering::SeqCst);
        let offers = buyer.eligible(&view, model, &Value::Null, None, protected);
        // B2, B5: a retained Book count already accounts for every opening up to its counter.
        // Otherwise replay the native endpoint's total and the later deals of the same offer.
        let mut native = BTreeMap::new();
        let mut slots: BTreeMap<OfferId, u64> = BTreeMap::new();
        for event in view.events.iter().filter(|event| event.source == book) {
            if event.name == "tee.offer.stored" {
                if let Some(id) = crate::offer_id(&event.data) {
                    native.remove(&id);
                    if let Some(left) = event.data[crate::NATIVE_SLOTS].as_u64() {
                        native.insert(id, left);
                    }
                }
                let left = event.data["slots"].as_u64();
                slots.extend(crate::offer_id(&event.data).zip(left));
            } else if let Some(left) =
                crate::opened_offer(book, event).and_then(|(_, id)| slots.get_mut(&id))
            {
                *left = left.saturating_sub(1);
            }
        }
        let (_, answers) = buyer.history(&view, book, &crate::offers_by_stream(&view, book));
        let (speeds, first_tokens) = (crate::speeds(&answers), crate::first_tokens(&answers));
        let measured = |medians: &BTreeMap<OfferId, (Fraction, u64)>, offer: &Offer| {
            let ((numerator, denominator), answers) = medians.get(&offer.id())?;
            Some(Measured {
                median: u64::try_from(&(numerator / denominator)).ok()?,
                answers: *answers,
            })
        };
        let offers = offers
            .into_iter()
            .map(|offer| OfferInfo {
                model: model.to_owned(),
                seller_wallet: offer.seller_wallet,
                provider: offer.provider.clone(),
                rates: offer.rates.clone(),
                expires_at: offer.expires_at,
                signed_at: offer.signed_at,
                slots: native
                    .get(&offer.id())
                    .or_else(|| slots.get(&offer.id()))
                    .copied()
                    .unwrap_or(0),
                protected: offer.protected.is_some(),
                tokens_per_second: measured(&speeds, &offer),
                first_token_ms: measured(&first_tokens, &offer),
                offer,
                book,
            })
            .collect();
        Offers {
            available: true,
            at: view.now,
            offers,
        }
    }

    /// An explicit purchase of a deal of `model`, ready once C2 (and X6 for a protected offer)
    /// passed. A direct selection orders exactly its offer and terms; a manual funding orders
    /// once with exactly its amount. The offers are those of the last background read; without a
    /// current one it waits for the next read.
    pub async fn buy(
        &self,
        model: &str,
        selection: Selection,
        funding: Funding,
    ) -> Result<Session, Error> {
        let buyer = &self.buyer;
        let model = market_model(model);
        let manual = match funding {
            // G6: the deal money with the Book's funding is one u128 attachment.
            Funding::Manual(amount)
                if amount == 0
                    || amount
                        .checked_add(book_call_funding(method::MARKET_ORDER))
                        .is_none() =>
            {
                return Err(Error::Invalid)
            }
            Funding::Manual(amount) => Some(amount),
            Funding::Auto => None,
        };
        let book = buyer.book(model);
        // An offer that left the Book after this view is refused by the Book (B4), which returns
        // the order's money (G11).
        let view = buyer.purchase_view(book).await;
        let view = view.filter(|_| !buyer.wallet.unserved(book));
        let view = view.ok_or(Error::Transport)?;
        if buyer.outdated(&view) {
            return Err(Error::Outdated);
        }
        let protected = buyer.protected.required.load(Ordering::SeqCst);
        let offers: Vec<Offer> = buyer
            .eligible(&view, model, &Value::Null, None, protected)
            .into_iter()
            .collect();
        let listing = |offer: &Offer| {
            offer
                .protected
                .as_ref()
                .map(|l| (l.tee_profile_sha256, l.offer_evidence_sha256))
        };
        // B4: the selected identity with its expected terms, at its current availability.
        if offers.is_empty() {
            return Err(match selection {
                Selection::Auto => Error::NoOffer,
                Selection::Direct(chosen) if chosen.book != book => Error::Invalid,
                Selection::Direct(_) => Error::Unavailable,
            });
        }
        let direct = match &selection {
            Selection::Auto => None,
            Selection::Direct(chosen) if chosen.book != book => return Err(Error::Invalid),
            Selection::Direct(chosen) => Some(
                offers
                    .iter()
                    .find(|offer| {
                        offer.id() == chosen.offer.id()
                            && offer.rates == chosen.offer.rates
                            && listing(offer) == listing(&chosen.offer)
                    })
                    .ok_or(Error::Unavailable)?,
            ),
        };
        let mut id = [0; 16];
        rand_core::OsRng.fill_bytes(&mut id);
        let key = (hex::encode(id), model.to_owned());
        let refs: Vec<&Offer> = offers.iter().collect();
        let choose = buyer.chooser(&view, book);
        let failed = Mutex::default();
        let deal = match (direct, manual) {
            // C1, C4: the existing automatic choice, which moves on a failed order.
            (None, None) => {
                let send = |offer| {
                    let (key, failed) = (&key, &failed);
                    async move {
                        let purchase = Some((false, None));
                        match buyer.order_funded(key, offer, purchase, failed).await {
                            Some(deal) => (Some(deal), None),
                            None => (None, Some(Next::Move)),
                        }
                    }
                };
                call(refs, choose, send).await.and_then(|(deal, _)| deal)
            }
            // One order of one offer.
            (direct, manual) => {
                let offer = match direct {
                    Some(offer) => offer,
                    None => choose(&refs).ok_or(Error::NoOffer)?,
                };
                if let Some(amount) = manual {
                    let minimum = self.minimum(offer, &view).ok_or(Error::Invalid)?;
                    if amount < minimum {
                        return Err(Error::Insufficient { minimum });
                    }
                }
                let purchase = (direct.is_some(), manual);
                buyer
                    .order_funded(&key, offer, Some(purchase), &failed)
                    .await
            }
        };
        let deal = match deal {
            Some(deal) => deal,
            None if offers.is_empty() => return Err(Error::NoOffer),
            None => return Err(failed.into_inner().unwrap().unwrap_or(Error::Failed)),
        };
        buyer.sessions.lock().unwrap().insert(key.clone(), deal);
        Ok(Session {
            id: key.0,
            model: key.1,
            purchased: true,
        })
    }

    /// B4, G3, G8: the Book's opening minimum.
    fn minimum(&self, offer: &Offer, view: &crate::View) -> Option<u128> {
        let market = view.value(self.buyer.parameters, "market");
        let bp = u32::try_from(market["commission_bp"].as_u64()?).ok()?;
        if bp > 10_000 {
            return None;
        }
        let worst = reserve(&offer.rates, None).max(offer.rates.reserve(None)?);
        let covered = self.buyer.covers();
        economics::checked_min_opening_money_for_rates_with_coverage(
            &offer.rates,
            worst,
            bp,
            covered,
        )
    }

    /// C0: one call with an OpenAI Chat Completions body: of the purchased `session`, or else of
    /// the session that C7 gives it, with the default selection and funding. The answer comes with
    /// the reference of its request.
    pub async fn chat(
        &self,
        body: Value,
        session: Option<&Session>,
    ) -> Result<(Request, Answer), Error> {
        self.chat_as(None, body, session).await
    }

    /// `chat` with the application's own `id` of the call, nonempty, which never leaves
    /// this computer. Before each request of the call goes out, the client writes a `Record` with the
    /// `id` to its disk: also for a request to another seller, and when the call ends without a
    /// `Request` or is cancelled. The usage of the request goes into its record, which stays after
    /// the end of the deal and until `acknowledge`: an application that does not acknowledge its
    /// records fills the disk. The client does not check that an `id` is new.
    pub async fn chat_with_id(
        &self,
        id: &str,
        body: Value,
        session: Option<&Session>,
    ) -> Result<(Request, Answer), Error> {
        if id.is_empty() {
            return Err(Error::Invalid);
        }
        self.chat_as(Some(id), body, session).await
    }

    /// Every request of `chat_with_id` that the application did not acknowledge, by its deal and
    /// number, also of an earlier process. It reads only the client's own state and disk. An error
    /// is one of the buyer's disk.
    pub fn records(&self) -> std::io::Result<Vec<Record>> {
        self.buyer.records()
    }

    /// Deletes the record of `request`; one that is gone already is no error. The usage of a request
    /// that was still pending is lost.
    pub fn acknowledge(&self, request: &Request) -> std::io::Result<()> {
        self.buyer.acknowledge(request)
    }

    /// C0: one call of an operation beside chat, such as a picture, an embedding or a transcription.
    /// The model is the one in its body; session, selection and funding are those of `chat`. An
    /// answer with status 200 is always a `Stream`, byte for byte as the provider sent it:
    /// `Stream::content_type` tells what it is.
    pub async fn operation(
        &self,
        operation: Operation,
        session: Option<&Session>,
    ) -> Result<(Request, Answer), Error> {
        let model = form::model(&operation.content_type, &operation.body).ok_or(Error::Invalid)?;
        if !operation.path.starts_with('/') {
            return Err(Error::Invalid);
        }
        let body = serde_json::json!({ "model": model });
        self.call_as(None, body, Some(Arc::new(operation)), session)
            .await
    }

    async fn chat_as(
        &self,
        id: Option<&str>,
        body: Value,
        session: Option<&Session>,
    ) -> Result<(Request, Answer), Error> {
        self.call_as(id, body, None, session).await
    }

    async fn call_as(
        &self,
        id: Option<&str>,
        body: Value,
        operation: Option<Arc<Operation>>,
        session: Option<&Session>,
    ) -> Result<(Request, Answer), Error> {
        let named = body["session_id"].as_str();
        let (header, purchased) = match session {
            None => (None, false),
            Some(session) => {
                if body["model"].as_str().map(market_model) != Some(&session.model)
                    || named.is_some_and(|id| id != session.id)
                {
                    return Err(Error::Invalid);
                }
                if self.session_kind(session.id(), session.model()) != Some(session.purchased) {
                    return Err(Error::UnknownSession);
                }
                (Some(session.id.as_str()), session.purchased)
            }
        };
        let failed = Arc::default();
        let reply = self
            .buyer
            .call_as(body, operation, header, purchased, id, &failed);
        answered(reply.await, &failed)
    }

    /// C7: `chat` in the session that the application names in its header `x-session-id`, unless the
    /// body has a `session_id`.
    pub async fn call(
        &self,
        body: Value,
        x_session_id: Option<&str>,
    ) -> Result<(Request, Answer), Error> {
        let failed = Arc::default();
        let reply = self.buyer.chat_as(body, x_session_id, false, None, &failed);
        answered(reply.await, &failed)
    }

    /// The provider's `usage` of the answer of `request`, from the end of the answer until the end of
    /// its deal, also after a restart; none if the provider reported none or the answer did not come
    /// to its end. That of a request of `chat_with_id` stays until `acknowledge` instead. It reads
    /// only the client's own state and disk. An error is one of the buyer's disk.
    pub fn usage(&self, request: &Request) -> std::io::Result<Option<Usage>> {
        self.buyer.usage(request)
    }

    /// X6.2: what this client holds of the protected package of `request`; it reads only the
    /// client's own state and disk. An error is one of the buyer's disk.
    pub fn receipt(&self, request: &Request) -> std::io::Result<Receipt> {
        receipt(&self.buyer, request)
    }

    /// C10 for a manually funded deal: one `market.next` with exactly `amount` and the Book's
    /// funding, once the earlier one has its outcome; it returns at the deal's next funding, at its
    /// closing, which refunds the `next` (S7), or at the send's definitive failure (G11).
    /// An unavailable current view returns `Error::Transport` before any send.
    pub async fn fund(&self, session: &Session, amount: u128) -> Result<(), Error> {
        let buyer = &self.buyer;
        let deal = self.deal(session)?;
        let manual = deal
            .kept
            .lock()
            .unwrap()
            .purchase
            .is_some_and(|(_, manual)| manual);
        // G6: the amount with the Book's funding is one u128 attachment.
        let value = amount.checked_add(book_call_funding(method::MARKET_NEXT));
        let Some(value) = value.filter(|_| amount > 0 && manual) else {
            return Err(Error::Invalid);
        };
        let seen = buyer.view.lock().unwrap().clone();
        let mut view = buyer.refresh(&seen).await.map_err(|_| Error::Transport)?;
        let closing = |view: &crate::View| {
            view.of_deal(deal.book, deal.deal.stream)
                .any(|e| matches!(e.name.as_str(), "tee.stream.closing" | "tee.stream.ended"))
        };
        if deal.closed.load(Ordering::SeqCst) || closing(&view) {
            return Err(Error::Closed);
        }
        if buyer.outdated(&view) {
            return Err(Error::Outdated);
        }
        let returned = |view: &crate::View| {
            view.events
                .iter()
                .filter(|e| {
                    e.source == deal.deal.stream
                        && e.name == "tee.stream.refunded"
                        && e.data["amount"]
                            .as_str()
                            .and_then(|n| n.parse::<u128>().ok())
                            == Some(amount)
                })
                .count()
        };
        let refunds = returned(&view);
        let fundings = buyer.money(&deal, &view).fundings;
        if !buyer.begin_funding(&deal, fundings) {
            return Err(if deal.closed.load(Ordering::SeqCst) {
                Error::Closed
            } else {
                Error::Pending
            });
        }
        let sent = buyer.send_funding(&deal, fundings, value).await;
        buyer.funding_sent(&deal, fundings, sent);
        let Sent::Unknown(nonce) = sent else {
            return Err(buyer.no_funds(value).await.unwrap_or(Error::Failed));
        };
        let mut reported = false;
        loop {
            if buyer.money(&deal, &view).fundings > fundings {
                return Ok(());
            }
            // S7: a deal that started closing sends the money of this `next` back.
            if closing(&view) {
                return Err(Error::Closed);
            }
            // S7: the Stream itself proved that the payment was returned.
            // A missing event cannot authorize another payment.
            if returned(&view) > refunds {
                // Refunded is a terminal observation. Keep the reservation until the
                // native outcome, so a delayed first payment cannot be spent twice.
                return Err(Error::Failed);
            }
            if let Some(nonce) = nonce {
                if buyer.failed(&view, deal.book, nonce).await {
                    let fuel = tee_market_api::FUEL;
                    if buyer.out_of_fuel(&view, deal.book, "market.next", fuel, nonce) {
                        return Err(Error::Refused(crate::OUT_OF_FUEL));
                    }
                    buyer.set_topped(&deal, |topped| {
                        topped.take_if(|(_, sent)| *sent == Some(nonce));
                    });
                    return Err(Error::Failed);
                }
            }
            if !reported
                && nonce.is_some_and(|n| {
                    view.events.iter().any(|e| {
                        e.source == buyer.address
                            && e.name == "tee.wallet.sent"
                            && e.data["nonce"].as_u64() == Some(n)
                            && e.data["method"].as_u64() == Some(method::MARKET_NEXT)
                            && crate::field(&e.data, "to") == deal.book
                    })
                })
            {
                eprintln!("deal {}: the wallet sent the top-up of {} to the Book. The Stream has yet to confirm funding.", short(&hex::encode(deal.deal.stream)), shell(amount));
                reported = true;
            }
            view = buyer.read_after(&view).await;
        }
    }

    /// C6: closes the session of the handle; the handle takes no further call.
    pub fn close(&self, session: &Session) -> Result<(), Error> {
        let key = (session.id.clone(), session.model.clone());
        let _running = self.buyer.running.lock().unwrap();
        let mut sessions = self.buyer.sessions.lock().unwrap();
        if let Some(deal) = sessions.get(&key) {
            if deal.kept.lock().unwrap().purchase.is_some() != session.purchased {
                return Err(Error::UnknownSession);
            }
        } else if !session.purchased
            || !matches!(
                self.buyer.purchase_state(&key),
                Some(crate::PurchaseState::Automatic { .. })
            )
        {
            return Err(Error::UnknownSession);
        }
        let deal = sessions.remove(&key);
        let first = deal
            .as_ref()
            .is_some_and(|deal| !deal.closed.swap(true, Ordering::SeqCst));
        if session.purchased {
            self.buyer.set_purchase(&key, crate::PurchaseState::Revoked);
        }
        drop(sessions);
        if let Some(deal) = deal.filter(|_| first) {
            self.buyer.schedule_close(&deal);
        }
        Ok(())
    }

    /// The live deal of the handle, of its kind: purchased or C7.
    fn deal(&self, session: &Session) -> Result<Arc<Open>, Error> {
        let deal = self.buyer.deal(&session.id, &session.model);
        let deal = deal.ok_or(Error::UnknownSession)?;
        let purchased = deal.kept.lock().unwrap().purchase.is_some();
        (purchased == session.purchased)
            .then_some(deal)
            .ok_or(Error::UnknownSession)
    }

    /// The client's shutdown, which dropping it is too: it takes no further call, its background
    /// reader stops and no deal is closed (C9).
    pub fn shutdown(self) {}

    /// C10: waits until the client has topped up what its deals need after the calls so far, which it
    /// otherwise does only while it runs. A program that ends after one call awaits it before
    /// `shutdown`; without it the deal is never topped up, and its calls get `402 not_covered`. It
    /// waits as long as the network gives no answer; dropping it loses nothing.
    pub async fn settle(&self) {
        self.buyer.settled().await;
    }

    fn session_kind(&self, id: &str, model: &str) -> Option<bool> {
        let key = (id.to_owned(), market_model(model).to_owned());
        let sessions = self.buyer.sessions.lock().unwrap();
        match sessions.get(&key) {
            Some(deal) => Some(deal.kept.lock().unwrap().purchase.is_some()),
            None => matches!(
                self.buyer.purchase_state(&key),
                Some(crate::PurchaseState::Automatic { .. })
            )
            .then_some(true),
        }
    }

    /// Every session with an order or a deal that has not ended, and its state. It reads only the
    /// client's own state and disk. An error is one of the buyer's disk.
    ///
    /// After a crash inside `buy`, or a cancelled one, the application does not know the session, but
    /// its order can still open a deal. It is safe to buy again once no session is `Unread` or
    /// `Ordering`: then every earlier order has its outcome. Its deal, if one opened, is `Open` if this
    /// client had it ready before the crash. One that nobody waits for any more is closed: it is
    /// `Closing`, and its money returns. A message that never ran has its outcome once the chain has
    /// passed its end, 300 s after it was made (P19).
    pub fn sessions(&self) -> std::io::Result<Vec<(Session, SessionState)>> {
        self.states(|_| true)
    }

    /// The state of the session `id` of `model`, as `sessions` gives it. A call in an automatically
    /// funded session that has `Ended` orders its next deal, unless the session was closed.
    pub fn session_state(&self, id: &str, model: &str) -> std::io::Result<SessionState> {
        let model = market_model(model);
        let mut found = self.states(|kept| kept.session == id && kept.model == model)?;
        Ok(found.pop().map_or(SessionState::Ended, |(_, state)| state))
    }

    /// `sessions` of the `wanted` records.
    fn states(
        &self,
        wanted: impl Fn(&Kept) -> bool,
    ) -> std::io::Result<Vec<(Session, SessionState)>> {
        let buyer = &self.buyer;
        let mut all = Kept::read_beside(&buyer.disk)?;
        all.retain(wanted);
        let (recovered, view, deals) = {
            // A deal and its record go together under this lock, which every call needs: the walk
            // over the events of the view comes after it.
            let _running = buyer.running.lock().unwrap();
            let open = buyer.deals.lock().unwrap().clone();
            let deals = all
                .into_iter()
                .filter(|kept| kept.file(&buyer.disk).exists());
            let deals = deals.map(|kept| {
                let sign = kept.keys.sign.verifying_key();
                let mut open = open.iter();
                let deal = open.find(|deal| deal.deal.keys.sign.verifying_key() == sign);
                let deal = deal.map(|deal| {
                    let live = buyer.deal(&kept.session, &kept.model);
                    let live = live.is_some_and(|live| Arc::ptr_eq(&live, deal));
                    (deal.clone(), live, deal.closed.load(Ordering::SeqCst))
                });
                (kept, deal)
            });
            let recovered = buyer.recovered.load(Ordering::SeqCst);
            let view = buyer.view.lock().unwrap().clone();
            (recovered, view, deals.collect::<Vec<_>>())
        };
        let open = deals.iter().filter_map(|(_, deal)| deal.as_ref());
        let events = view.of_deals(open.map(|(deal, ..)| (deal.deal.stream, deal.book)));
        let mut sessions = BTreeMap::new();
        for (kept, deal) in deals {
            let state = match deal {
                _ if !recovered => SessionState::Unread,
                None => SessionState::Ordering,
                Some((deal, live, closed)) => {
                    let events = &events[&deal.deal.stream];
                    self.state(&deal, live, closed, events)
                }
            };
            let session = Session {
                id: kept.session,
                model: kept.model,
                purchased: kept.purchase.is_some(),
            };
            let key = (session.id.clone(), session.model.clone());
            let known = sessions.get(&key);
            if known.is_none_or(|(_, known): &(_, SessionState)| state.rank() > known.rank()) {
                sessions.insert(key, (session, state));
            }
        }
        Ok(sessions.into_values().collect())
    }

    /// The state of a `deal` that has not ended, from its `events`: whether it is the `live` one of
    /// its session and whether the client `closed` it.
    fn state(&self, deal: &Open, live: bool, closed: bool, events: &[&Event]) -> SessionState {
        let stream = deal.deal.stream;
        let rates = deal.rates.clone();
        let mut events_of = events.iter();
        if closed || events_of.any(|e| e.source == stream && e.name == "tee.stream.closing") {
            return SessionState::Closing { stream, rates };
        }
        if !live {
            return SessionState::Ordering;
        }
        let balance = *deal.balance.lock().unwrap();
        let free = balance.map(|balance| {
            let mut money = self.buyer.money_of(deal, events.iter().copied());
            money.balance = balance;
            u128::try_from(money.free()).unwrap_or(0)
        });
        SessionState::Open {
            stream,
            rates,
            free,
        }
    }

    /// C7, C9: a known session handle, including an automatic purchase between deals.
    pub fn session(&self, id: &str, model: &str) -> Option<Session> {
        let purchased = self.session_kind(id, model)?;
        Some(Session {
            id: id.to_owned(),
            model: market_model(model).to_owned(),
            purchased,
        })
    }

    /// Internal test access to the buyer client behind the facade.
    #[cfg(any(test, feature = "test-access"))]
    pub fn buyer(&self) -> &Arc<Buyer> {
        &self.buyer
    }
}

/// A reply with the reference of its request; `failed` is why the last order of its call opened no
/// deal.
fn answered(
    (sent, reply): (Option<([u8; 64], u64)>, Reply),
    failed: &Mutex<Option<Error>>,
) -> Result<(Request, Answer), Error> {
    let request = sent.map(|(stream, n)| Request { stream, n });
    // An answer is always the answer of a request that went out.
    match (request, reply) {
        (Some(request), Reply::Json(status, body)) => Ok((request, Answer::Json(status, body))),
        (Some(request), Reply::Stream(head, rest)) => {
            let head = Some(head).filter(|head| !head.is_empty());
            Ok((request, Answer::Stream(Stream { head, rest })))
        }
        (request, _) => Err(match failed.lock().unwrap().take() {
            Some(
                error @ (Error::NoFunds { .. }
                | Error::Outdated
                | Error::NoOffer
                | Error::Transport),
            ) if request.is_none() => error,
            _ => Error::NoAnswer(request),
        }),
    }
}

/// X6.2: a kept package is in its custody file, which the buyer writes only after verifying it
/// and before its acknowledgement, so a lost acknowledgement or a later read hides nothing; a
/// package still awaited, or found incomplete, is in the buyer's state.
pub(crate) fn receipt(buyer: &Buyer, request: &Request) -> std::io::Result<Receipt> {
    let file = evidence::custody_file(&buyer.disk, &request.stream, request.n);
    match std::fs::read(file) {
        Ok(package) => return Ok(Receipt::Kept(package)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let key = (request.stream, request.n);
    let packages = buyer.protected.packages.lock().unwrap();
    Ok(match packages.get(&key).map(|package| &package.outcome) {
        Some(evidence::Outcome::Incomplete) => Receipt::Incomplete,
        Some(_) => Receipt::Pending,
        None => Receipt::NotApplicable,
    })
}

/// G6: what the buyer paid the Book beside the money of the `tee.stream.funded` `event` of a deal:
/// its first funding is that of the `order`, every later one that of a `next`.
pub fn funding_cost(view: &View, event: &Event) -> u128 {
    book_call_funding(match first_funding(view, event) {
        true => method::MARKET_ORDER,
        false => method::MARKET_NEXT,
    })
}

fn first_funding(view: &View, event: &Event) -> bool {
    let first = |e: &&Event| e.source == event.source && e.name == event.name;
    let first = view.events.iter().find(first);
    first.is_some_and(|first| first.id == event.id)
}

/// S1, B5: the money that the buyer put into a deal with the `tee.stream.funded` `event`. The first
/// event is without what the deployment holds until the end of the deal, so the terms of the deal
/// say it. None while the view does not have them.
pub fn funding(view: &View, event: &Event) -> Option<u128> {
    if !first_funding(view, event) {
        return event.data["amount"].as_str()?.parse().ok();
    }
    view.events.iter().find_map(|opening| {
        let terms = crate::opened_terms(opening.source, opening)?;
        (terms[..64] == event.source).then_some(())?;
        Some(u128::from_be_bytes(terms[336..352].try_into().ok()?))
    })
}

/// Native market stand adapter: the reports of its `events` as the results of their requests.
#[cfg(feature = "test-access")]
#[doc(hidden)]
pub fn stand_requests(mut events: Vec<Event>) -> Vec<Event> {
    crate::network::open_reports(&mut Default::default(), &mut events);
    events
}
