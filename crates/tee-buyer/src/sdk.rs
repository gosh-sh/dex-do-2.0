//! The buyer SDK facade over the one `Buyer` (`TEE_Market.md` C0-C11): startup over an injected
//! native transport, offer inspection, an explicit purchase with a direct or an automatic
//! selection and a manual or an automatic funding, calls, manual funding, the X6 package of a
//! request, close and shutdown. The default lazy call keeps the automatic selection and funding
//! unchanged.

use crate::{
    call, evidence, network::NetworkWallet, reserve, Allow, Buyer, Next, Offer, Reply, Sent, Sort,
    View, Wallet,
};
use rand_core::RngCore;
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tee_market_api::economics;
use tee_seller::{k1, network::NetworkChain, Fees};
use tokio::task::JoinHandle;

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

/// The buyer client of one Wallet, with its one background reader (C11).
///
/// Dropping the client is its shutdown: it takes no further call, its background reader and
/// the package reads under it stop, and no deal is closed. The disk keeps each deal's keys,
/// request numbers and purchase mode (C9), so `Client::start` on the same disk resumes them.
pub struct Client {
    buyer: Arc<Buyer>,
    follow: JoinHandle<()>,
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

/// A verified orderable offer of a model's canonical Book, as one read showed it.
#[derive(Clone)]
pub struct OfferInfo {
    pub model: String,
    pub seller_wallet: [u8; 64],
    /// The canonical provider endpoint.
    pub provider: String,
    /// Input, cached input and output prices per million tokens.
    pub prices: [u64; 3],
    pub context_length: u32,
    pub expires_at: u64,
    pub signed_at: u64,
    /// The deals that the offer can still open (B5).
    pub slots: u64,
    /// A verified protected listing; not a live qualification.
    pub protected: bool,
    offer: Offer,
    /// The canonical Book of the read; a direct selection buys only from it.
    book: [u8; 64],
}

/// The offers of one read, with the block time of that read.
pub struct Offers {
    /// Whether this call obtained an authenticated Book view.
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
    /// No eligible offer for an automatic selection.
    NoOffer,
    /// The directly selected offer is not orderable with its terms; nothing else is bought.
    Unavailable,
    /// The manual deal money is below the B4 minimum of the offer.
    Insufficient { minimum: u128 },
    /// The order or `next` was refused or never went out, which `NetworkChain::send_error` then
    /// explains, or its deal failed C2 or X6.
    Failed,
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
        let buyer = Buyer::start(transport, address, parameters, packages, gosh, fees, disk).await;
        let follow = tokio::spawn(buyer.clone().follow());
        Client { buyer, follow }
    }

    /// The buyer client of the Wallet of `seed` on the network `chain`. It neither deploys nor
    /// funds the Wallet (K1).
    pub async fn connect(
        chain: Arc<NetworkChain>,
        seed: &[u8; 32],
        packages: k1::PackageIds,
        gosh: [u8; 32],
        fees: Fees,
        disk: PathBuf,
    ) -> Self {
        let key = ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .to_bytes();
        let address = k1::wallet(&packages, &gosh, &key);
        let transport = Arc::new(NetworkWallet::new(chain, seed, address));
        let setup = Setup {
            address,
            parameters: k1::parameters(&packages, &gosh),
            packages,
            gosh,
            fees,
            disk,
        };
        Self::start(transport, setup).await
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

    /// For the user of a ready program: tells each payment into a deal and what came back from an
    /// ended one, as the client reads them from this call on, and each new `trouble` that holds the
    /// client up, such as `NetworkChain::send_error`. It looks once per `block` and never ends.
    pub fn news<'a>(
        &'a self,
        trouble: impl Fn() -> Option<String> + 'a,
        block: Duration,
        say: impl Fn(String) + 'a,
    ) -> impl std::future::Future<Output = ()> + 'a {
        let (mut last, mut told) = (self.view(), None);
        let mut since = last.now;
        async move {
            loop {
                tokio::time::sleep(block).await;
                let view = self.view();
                // The first read brings the past, and so does a later one that finds another Book.
                if since == 0 {
                    since = view.now;
                }
                let new = view.events.iter().skip(last.events.len());
                for event in new.filter(|event| event.block_time >= since) {
                    let text = |name: &str| event.data[name].as_str().unwrap_or_default();
                    match event.name.as_str() {
                        "tee.stream.funded" => say(format!(
                            "deal {}: {} SHELL base units went in; this also cost {} for the Book \
                             and the network's fees",
                            hex::encode(event.source),
                            text("amount"),
                            tee_market_api::BOOK_FEE
                        )),
                        "tee.deal.ended" => say(format!(
                            "deal {}: ended, {} SHELL base units came back",
                            text("stream"),
                            text("refunded")
                        )),
                        _ => {}
                    }
                }
                last = view;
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

    /// C1: the buyer's own filter of the offers it permits (endpoint, model, price, context), which
    /// every listing and choice applies before ranking, with no fallback to an excluded offer;
    /// none permits every offer.
    pub fn allow(&self, allow: Option<Allow>) {
        *self.buyer.allow.lock().unwrap() = allow;
    }

    /// C1, X6, GOSH Sandbox §5 `receipt_required`: a TEE-only choice: only protected offers on a
    /// live qualification, with no fallback to plain TLS.
    pub fn require_protected(&self, required: bool) {
        self.buyer
            .protected
            .required
            .store(required, Ordering::SeqCst);
    }

    /// The verified orderable offers of `model`'s canonical Book. Nothing is bought.
    pub async fn offers(&self, model: &str) -> Offers {
        let buyer = &self.buyer;
        let book = buyer.book(model);
        let view = if buyer.follow_book(book) {
            buyer.first_view(book).await
        } else {
            buyer.discovery_view().await
        };
        let Some(view) = view else {
            return Offers {
                available: false,
                at: 0,
                offers: Vec::new(),
            };
        };
        let protected = buyer.protected.required.load(Ordering::SeqCst);
        let offers = buyer.eligible(&view, model, &Value::Null, protected);
        let offers = offers
            .into_iter()
            .map(|(offer, slots)| OfferInfo {
                model: model.to_owned(),
                seller_wallet: offer.seller_wallet,
                provider: offer.provider.clone(),
                prices: offer.prices,
                context_length: offer.context_length,
                expires_at: offer.expires_at,
                signed_at: offer.signed_at,
                slots,
                protected: offer.protected.is_some(),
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
    /// once with exactly its amount.
    pub async fn buy(
        &self,
        model: &str,
        selection: Selection,
        funding: Funding,
    ) -> Result<Session, Error> {
        let buyer = &self.buyer;
        let manual = match funding {
            // G6: the deal money with the Book's tariff is one u128 attachment.
            Funding::Manual(amount)
                if amount == 0 || amount.checked_add(tee_market_api::BOOK_FEE).is_none() =>
            {
                return Err(Error::Invalid)
            }
            Funding::Manual(amount) => Some(amount),
            Funding::Auto => None,
        };
        let book = buyer.book(model);
        buyer.follow_book(book);
        let view = buyer.discovery_view().await.ok_or(Error::Transport)?;
        let protected = buyer.protected.required.load(Ordering::SeqCst);
        let offers: Vec<Offer> = buyer
            .eligible(&view, model, &Value::Null, protected)
            .into_iter()
            .map(|(offer, _)| offer)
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
                            && offer.prices == chosen.offer.prices
                            && offer.context_length == chosen.offer.context_length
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
        let deal = match (direct, manual) {
            // C1, C4: the existing automatic choice, which moves on a failed order.
            (None, None) => {
                let send = |offer| {
                    let key = &key;
                    async move {
                        match buyer.order_funded(key, offer, Some((false, None))).await {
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
                buyer.order_funded(&key, offer, Some(purchase)).await
            }
        };
        let deal = match deal {
            Some(deal) => deal,
            None if offers.is_empty() => return Err(Error::NoOffer),
            None => return Err(Error::Failed),
        };
        buyer.sessions.lock().unwrap().insert(key.clone(), deal);
        Ok(Session {
            id: key.0,
            model: key.1,
            purchased: true,
        })
    }

    /// B4, G3, G8: the Book's opening minimum plus the first invoice report route.
    fn minimum(&self, offer: &Offer, view: &crate::View) -> Option<u128> {
        let market = view.value(self.buyer.parameters, "market");
        let value = |name: &str| u32::try_from(market[name].as_u64()?).ok();
        let worst = reserve(offer.prices, offer.context_length, None);
        economics::checked_min_manual_order_money(
            worst,
            value("commission_bp")?,
            value("closing_s")?,
            value("stream_idle_s")?,
            self.buyer.fees.invoice_report,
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
        let named = body["session_id"].as_str();
        let (header, purchased) = match session {
            None => (None, false),
            Some(session) => {
                if body["model"] != session.model.as_str()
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
        let (sent, reply) = self.buyer.chat_as(body, header, purchased).await;
        let request = sent.map(|(stream, n)| Request { stream, n });
        // An answer is always the answer of a request that went out.
        match (request, reply) {
            (Some(request), Reply::Json(status, body)) => Ok((request, Answer::Json(status, body))),
            (Some(request), Reply::Stream(head, rest)) => {
                let head = Some(head);
                Ok((request, Answer::Stream(Stream { head, rest })))
            }
            (request, _) => Err(Error::NoAnswer(request)),
        }
    }

    /// X6.2: what this client holds of the protected package of `request`; it reads only the
    /// client's own state and disk. An error is one of the buyer's disk.
    pub fn receipt(&self, request: &Request) -> std::io::Result<Receipt> {
        receipt(&self.buyer, request)
    }

    /// C10 for a manually funded deal: one `market.next` with exactly `amount` and the Book's
    /// tariff, once the earlier one has its outcome; it returns at the deal's next funding, at its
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
        // G6: the amount with the Book's tariff is one u128 attachment.
        let value = amount.checked_add(tee_market_api::BOOK_FEE);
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
            return Err(Error::Failed);
        };
        loop {
            if buyer.money(&deal, &view).fundings > fundings {
                return Ok(());
            }
            // S7: a deal that started closing sends the money of this `next` back.
            if closing(&view) {
                return Err(Error::Closed);
            }
            if let Some(nonce) = nonce {
                if buyer.failed(&view, deal.book, nonce).await {
                    buyer.set_topped(&deal, |topped| {
                        topped.take_if(|(_, sent)| *sent == Some(nonce));
                    });
                    return Err(Error::Failed);
                }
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
    fn deal(&self, session: &Session) -> Result<Arc<crate::Open>, Error> {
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

    fn session_kind(&self, id: &str, model: &str) -> Option<bool> {
        let key = (id.to_owned(), model.to_owned());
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

    /// C7, C9: a known session handle, including an automatic purchase between deals.
    pub fn session(&self, id: &str, model: &str) -> Option<Session> {
        let purchased = self.session_kind(id, model)?;
        Some(Session {
            id: id.to_owned(),
            model: model.to_owned(),
            purchased,
        })
    }

    /// Internal test access to the buyer client behind the facade.
    #[cfg(any(test, feature = "test-access"))]
    pub fn buyer(&self) -> &Arc<Buyer> {
        &self.buyer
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
