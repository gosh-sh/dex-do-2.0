//! The application calls of the trade through the public buyer SDK (`tee_buyer::sdk`), and its
//! purchases with a direct selection or a manual funding on the same stand. The diagnostics stay
//! on the buyer client behind the facade.

use super::*;
use tee_buyer::sdk::{
    Answer, Client, Error, Funding, OfferInfo, Request, Selection, Session, Stream,
};

/// C0: the answer of the SDK to a call of the application, with the reference of its request.
async fn called(
    client: &Client,
    body: Value,
    session: Option<&Session>,
) -> Result<(Request, Answer), Error> {
    client.chat(body, session).await
}

/// C0: the answer of the SDK to a call of the application.
pub(super) async fn ask(
    client: &Client,
    body: Value,
    session: Option<&Session>,
) -> Result<Answer, Error> {
    called(client, body, session)
        .await
        .map(|(_, answer)| answer)
}

/// An answer, as a test failure shows it.
pub(super) fn shown(answer: &Result<Answer, Error>) -> String {
    match answer {
        Ok(Answer::Json(status, body)) => format!("Json({status}, {body})"),
        Ok(Answer::Stream(_)) => "Stream".into(),
        Err(error) => format!("{error:?}"),
    }
}

/// C0: the rest of a stream, to its end.
pub(super) async fn read(stream: &mut Stream) -> Vec<u8> {
    let mut read = Vec::new();
    while let Some(chunk) = stream.chunk().await.unwrap() {
        read.extend_from_slice(&chunk);
    }
    read
}

/// The deal of a call: of its purchased session, or of the session that its body names.
fn deal_of(client: &Client, body: &Value, session: Option<&Session>) -> Option<Arc<Open>> {
    let id = session.map_or_else(|| body["session_id"].as_str().unwrap(), Session::id);
    client.buyer().deal(id, MODEL)
}

/// C0, C4, C8: the answer of a call once the seller program serves it: the number of its request
/// and the answer. The SDK's reference of the request is the deal's last request.
async fn answered(client: &Client, body: Value, session: Option<&Session>) -> (u64, Answer) {
    let answer = async {
        loop {
            match called(client, body.clone(), session).await {
                Ok((_, Answer::Json(402 | 503, _))) => {
                    // P14: the seller program is not ready, or it has not read the deal's money yet.
                    tokio::time::sleep(Duration::from_secs(1)).await
                }
                Ok((request, answer)) => {
                    let deal = deal_of(client, &body, session).unwrap();
                    let last = Request {
                        stream: deal.deal.stream,
                        n: deal.next() - 1,
                    };
                    assert_eq!(request, last, "SDK request reference");
                    return (request.n, answer);
                }
                answer => panic!("{}", shown(&answer.map(|(_, answer)| answer))),
            }
        }
    };
    answer.await
}

/// C0, C4, C8: the stream of a call once the seller program serves it: the number of its request
/// and the stream from its start.
pub(super) async fn streaming(client: &Client, session: &str) -> (u64, Stream) {
    match answered(client, call(session), None).await {
        (n, Answer::Stream(stream)) => (n, stream),
        (_, Answer::Json(status, body)) => panic!("Json({status}, {body})"),
    }
}

/// A call of the session served to its end, and the number of its request.
pub(super) async fn served(client: &Client, session: &str) -> u64 {
    let (n, mut stream) = streaming(client, session).await;
    read(&mut stream).await;
    n
}

/// Step 12 targets preserve the initial application result of the call: the deal of the session
/// with the seller of the miner `sign` and the number of the request of that call.
pub(super) async fn step12_stream(
    client: &Client,
    sign: [u8; 32],
    session: &str,
) -> (Arc<Open>, u64) {
    candidate(client.buyer(), sign).await;
    let answer = ask(client, call(session), None).await;
    let Ok(Answer::Stream(mut stream)) = answer else {
        panic!(
            "Step 12 INCONCLUSIVE: original call for {session}: {}",
            shown(&answer)
        );
    };
    let initial = read(&mut stream).await;
    assert!(initial.ends_with(b"data: [DONE]\n\n"));
    assert_eq!(buyer::terminal_error(&initial), None);
    let deal = client
        .buyer()
        .deal(session, MODEL)
        .expect("original Step 12 session");
    assert_eq!(
        deal.deal.miner, sign,
        "Step 12 INCONCLUSIVE: seller of {session}"
    );
    let n = deal.next() - 1;
    (deal, n)
}

/// C6: the application closes its session through the SDK while the session has its deal.
pub(super) fn close(client: &Client, session: &str) {
    if let Some(handle) = client.session(session, MODEL) {
        assert_eq!(client.close(&handle), Ok(()));
    }
}

/// P14, C4: an answer of the seller program itself, as the SDK gives it to the application.
pub(super) fn own(answer: Result<Answer, Error>, status: u16, code: &str) {
    let Ok(Answer::Json(got, body)) = answer else {
        panic!("{}", shown(&answer));
    };
    assert_eq!(got, status, "{body}");
    error_body(&body, code);
    assert!(body["error"].get("metadata").is_none(), "{body}");
}

/// One purchased deal: its session, its deal and the offer that the book gave for its seller.
pub(super) struct Bought {
    pub(super) session: Session,
    pub(super) deal: Arc<Open>,
    offer: Offer,
}

/// What the purchases leave to the rest of the trade: the deals for their settlement and the
/// direct offer of the seller that leaves the book later.
pub(super) struct Purchases {
    pub(super) bought: Vec<Bought>,
    pub(super) stale: OfferInfo,
}

/// B4, B5, S1, G8: the one order that went out since `before` and its deal on the chain carry
/// exactly the expected seller, provider, prices, context and deal money.
async fn ordered_exactly(
    stand: &Stand,
    gate: &priority::OrderGate,
    before: usize,
    deal: &Open,
    offer: &Offer,
    money: u128,
) {
    let book = stand.book();
    let orders = gate.selections();
    assert_eq!(
        orders.len(),
        before + 1,
        "SDK one order of the purchase, no substitute"
    );
    let (to, fields, value) = &orders[before];
    assert_eq!(*to, book);
    let mut expected = offer.seller_wallet.to_vec();
    expected.extend(32u32.to_le_bytes());
    expected.extend(buyer::digest(&offer.provider));
    assert_eq!(fields[..100], expected, "B4 seller wallet and provider");
    assert_eq!(fields[164..], offer.rates.to_bytes(), "B4 expected rates");
    // G6: the deal money with the Book's funding.
    assert_eq!(*value, money + super::book_funding("market.order"));
    let stream = deal.deal.stream;
    let deployed = |events: &[Event]| {
        events
            .iter()
            .filter(|e| e.source == book && e.name == "tee.stream.deployed")
            .filter_map(|e| buyer::decode_terms(book, &e.data))
            .find(|terms| terms[..64] == stream)
    };
    let chain = stand.wait("the purchased deal", deployed).await;
    let (buyer_wallet, _) = stand.wallet(BUYER);
    assert_eq!(chain[64..128], offer.seller_wallet);
    assert_eq!(chain[128..192], buyer_wallet);
    assert_eq!(chain[256..288], offer.miner_pubkey);
    let rates = json!(hex::encode(offer.rates.to_bytes()));
    let of = json!(hex::encode(stream));
    let same = |data: &Value| data["stream"] == of && data["rates"] == rates && data["parts"] == 1;
    stand.event(book, "tee.stream.rates", same).await;
    assert_eq!(chain[336..352], money.to_be_bytes(), "B5 deal money");
    assert_eq!(
        buyer::provider(&chain),
        Some(buyer::digest(&offer.provider))
    );
    // S1, G8: the first money of the stream contract, without `init_fee`, `callback_fee` and the
    // route of the deploy.
    let route = tee_market_api::economics::stream_deploy_route_for_rates(&offer.rates);
    let funded = json!((money - stand.fee("deploy") - route).to_string());
    let first = |data: &Value| data["amount"] == funded;
    stand.event(stream, "tee.stream.funded", first).await;
}

/// How many fundings the stream has, as the chain shows them.
fn fundings(stand: &Stand, stream: [u8; 64]) -> usize {
    let seen = stand.seen.lock().unwrap();
    let of = |e: &&Event| e.source == stream && e.name == "tee.stream.funded";
    seen.iter().filter(of).count()
}

/// C0, C3, S3: one call of the purchased session served to its end, JSON or SSE, and its request
/// paid by the G3 amount of 812 input and 500 output tokens at the deal's prices.
async fn served_once(client: &Client, bought: &Bought, stream: bool) {
    let body = json!({"model":MODEL,"messages":[],"stream":stream});
    let (n, answer) = answered(client, body, Some(&bought.session)).await;
    match answer {
        Answer::Stream(mut answer) => {
            let read = read(&mut answer).await;
            assert!(stream && read.ends_with(b"data: [DONE]\n\n"));
            assert_eq!(buyer::terminal_error(&read), None);
        }
        Answer::Json(status, body) => assert!(!stream && status == 200, "{body}"),
    }
    let [input, output] = [0, 4].map(|kind| u128::from(bought.offer.rates.lines[kind].price));
    let paid = (812 * input + 500 * output) / 1_000_000;
    let paid = u64::try_from(paid).unwrap();
    assert_eq!(
        closed(client.buyer(), &bought.deal, n).await,
        [1, 200, 812, 500, 0, paid]
    );
}

/// U4, K3: GOSH retires the miner release of the buyer's program, here the older one, which nothing
/// uses any more. From then on the program pays nothing: no purchase, no `fund` and no order for a call
/// without a deal. A call on an open deal is still served and paid for. Returns the program's own
/// release, which the caller puts back once the open deals are closed.
async fn retired(
    stand: &Stand,
    client: &Client,
    gate: &priority::OrderGate,
    bought: &Bought,
    offer: &OfferInfo,
    more: u128,
) -> Option<String> {
    let buyer = client.buyer();
    let older = stand.record["older_release"].as_str().unwrap().to_owned();
    let own = buyer.release.lock().unwrap().replace(older.clone());
    let retire = tee_market_api::RetireArgs {
        release_id: hex::decode(&older).unwrap().try_into().unwrap(),
        retire_at: client.view().now,
    };
    stand
        .relay_bytes(
            "code_store",
            "code_store.retire",
            &tee_market_api::Encode::to_bytes(&retire),
        )
        .await;
    let store = stand.shared("code_store");
    let of = |data: &Value| data["release_id"] == older;
    seen(buyer, "the retirement", |view| {
        view.newest(store, "tee.release.retiring", of).map(drop)
    })
    .await;
    let (wallet, _) = stand.wallet(BUYER);
    let paid = async || {
        stand.read().await;
        let events = stand.seen.lock().unwrap();
        // U4 still requires C6 cleanup. Count every send except a confirmed zero-value close.
        let methods = stand.methods.lock().unwrap();
        let of = |e: &&Event| {
            e.source == wallet
                && e.name == "tee.wallet.sent"
                && !e.data["nonce"].as_u64().is_some_and(|nonce| {
                    let key = (BUYER.to_owned(), nonce);
                    methods
                        .get(&key)
                        .is_some_and(|method| method == "stream.close")
                })
        };
        (gate.selections().len(), events.iter().filter(of).count())
    };
    let before = paid().await;
    let direct = Selection::Direct(Box::new(offer.clone()));
    for selection in [direct, Selection::Auto] {
        let refused = client.buy(MODEL, selection, Funding::Auto).await;
        assert_eq!(refused, Err(Error::Outdated));
    }
    assert_eq!(
        client.fund(&bought.session, more).await,
        Err(Error::Outdated)
    );
    let answer = ask(client, call("a retired program"), None).await;
    assert!(matches!(answer, Err(Error::Outdated)), "{}", shown(&answer));
    served_once(client, bought, true).await;
    assert_eq!(paid().await, before, "SDK a retired program pays nothing");
    println!("SDK retired release");
    own
}

/// The SDK's purchases on the trade's two live sellers: all four combinations of a direct or an
/// automatic selection with a manual or an automatic funding, their exact orders and deals, the
/// background top-up only of the automatically funded deals and an explicit one of a manually
/// funded deal, the refusals, a manual order of exactly the B4 minimum, the retirement of the
/// program's release and the close after it. `sellers` are the miners of the two sellers.
pub(super) async fn purchases(
    stand: &Arc<Stand>,
    client: &Client,
    gate: &priority::OrderGate,
    values: &[Value; 2],
    sellers: [[u8; 32]; 2],
) -> Purchases {
    let buyer = client.buyer();
    let book = stand.book();
    let [_, market] = values;
    let (buyer_wallet, _) = stand.wallet(BUYER);
    // B1, B2: the live offer of each seller as the book gives it, independently of the SDK.
    let mut live = Vec::new();
    for miner in sellers {
        candidate(buyer, miner).await;
        live.push(stand.offer(miner).await);
    }
    let offers = client.offers(MODEL).await;
    assert!(offers.at > 0);
    let listed = |offer: &Offer| {
        let of = |info: &&OfferInfo| info.seller_wallet == offer.seller_wallet;
        let mut of = offers.offers.iter().filter(of);
        let info = of
            .next()
            .cloned()
            .expect("SDK the seller's offer is listed");
        assert!(of.next().is_none());
        assert_eq!(info.model, MODEL);
        assert_eq!(info.provider, offer.provider);
        assert_eq!(info.rates, offer.rates);
        assert!(info.slots > 0 && !info.protected);
        info
    };
    let infos: Vec<OfferInfo> = live.iter().map(listed).collect();
    let [first, second] = [&live[0], &live[1]];
    let target = |offer: &Offer| stand.deal_money(offer, values);
    let of_seller = |deal: &Open| {
        let seller = |offer: &&Offer| offer.seller_wallet == deal.seller();
        live.iter().find(seller).expect("a listed seller").clone()
    };
    let buy = async |selection, funding| {
        let before = gate.selections().len();
        let session = client.buy(MODEL, selection, funding).await.unwrap();
        let deal = buyer.deal(session.id(), MODEL).unwrap();
        (before, session, deal)
    };

    // A direct selection with a manual funding: exactly the second seller's offer, with an amount
    // that is not the automatic target.
    let money = target(second) + 7;
    let (before, session, deal) = buy(
        Selection::Direct(Box::new(infos[1].clone())),
        Funding::Manual(money),
    )
    .await;
    ordered_exactly(stand, gate, before, &deal, second, money).await;
    let direct_manual = Bought {
        session,
        deal,
        offer: second.clone(),
    };
    // A direct selection with the automatic funding: exactly the first seller's offer, C2 target.
    let money = target(first);
    let (before, session, deal) =
        buy(Selection::Direct(Box::new(infos[0].clone())), Funding::Auto).await;
    ordered_exactly(stand, gate, before, &deal, first, money).await;
    let direct_auto = Bought {
        session,
        deal,
        offer: first.clone(),
    };
    // An automatic selection with a manual funding: one C1 choice, ordered with exactly the amount.
    let money = target(first).max(target(second)) + 11;
    let (before, session, deal) = buy(Selection::Auto, Funding::Manual(money)).await;
    let offer = of_seller(&deal);
    ordered_exactly(stand, gate, before, &deal, &offer, money).await;
    let auto_manual = Bought {
        session,
        deal,
        offer,
    };
    // An automatic selection with the automatic funding: the default purchase.
    let (before, session, deal) = buy(Selection::Auto, Funding::Auto).await;
    let offer = of_seller(&deal);
    let money = target(&offer);
    ordered_exactly(stand, gate, before, &deal, &offer, money).await;
    let auto_auto = Bought {
        session,
        deal,
        offer,
    };
    // C0: JSON and SSE answers of the purchased sessions, and their payment (S3).
    served_once(client, &direct_manual, false).await;
    served_once(client, &direct_auto, true).await;
    served_once(client, &auto_manual, true).await;
    served_once(client, &auto_auto, false).await;
    println!("SDK purchases");

    // C10: expose the free money of every purchase to unsettled work.
    let bought = [direct_manual, direct_auto, auto_manual, auto_auto];
    for deal in &bought {
        hold_free_money(buyer, &deal.deal).await;
    }
    for automatic in [&bought[1], &bought[3]] {
        let stream = automatic.deal.deal.stream;
        let topped = |events: &[Event]| {
            let of = |e: &&Event| e.source == stream && e.name == "tee.stream.funded";
            (events.iter().filter(of).count() > 1).then_some(())
        };
        stand.wait("the automatic top-up", topped).await;
    }
    stand.read().await;
    for manual in [&bought[0], &bought[2]] {
        assert_eq!(
            fundings(stand, manual.deal.deal.stream),
            1,
            "SDK no implicit top-up of a manually funded deal"
        );
    }
    for deal in &bought {
        deal.deal.open.lock().unwrap().remove(&u64::MAX);
    }
    // The explicit funding of a manually funded deal: one `next` of exactly the amount (C10, G6).
    let more = stand.money(&bought[0].offer, market).cost(None);
    assert_eq!(client.fund(&bought[0].session, more).await, Ok(()));
    let stream = bought[0].deal.deal.stream;
    let exact = json!(more.to_string());
    stand
        .event(stream, "tee.stream.funded", |data| data["amount"] == exact)
        .await;
    let next = |data: &Value| next_payment(data, book, more);
    stand.event(buyer_wallet, "tee.wallet.sent", next).await;
    assert_eq!(fundings(stand, stream), 2);

    println!("SDK funding");

    // Refusals. No funding of an automatically funded deal and no zero amount.
    assert_eq!(
        client.fund(&bought[1].session, more).await,
        Err(Error::Invalid)
    );
    assert_eq!(
        client.fund(&bought[0].session, 0).await,
        Err(Error::Invalid)
    );
    // B4, G3, G8: a manual purchase must fund the opening and the deposit of one million tokens.
    let minimum = stand.deal_money(first, &[Value::Null, market.clone()]);
    let before = gate.selections().len();
    let short = client
        .buy(
            MODEL,
            Selection::Direct(Box::new(infos[0].clone())),
            Funding::Manual(minimum - 1),
        )
        .await;
    assert_eq!(short, Err(Error::Insufficient { minimum }));
    assert_eq!(
        gate.selections().len(),
        before,
        "SDK no order below the manual minimum"
    );
    // At the minimum, one order carries exactly the selected deal money and the Book tariff.
    let (before, session, deal) = buy(
        Selection::Direct(Box::new(infos[0].clone())),
        Funding::Manual(minimum),
    )
    .await;
    ordered_exactly(stand, gate, before, &deal, first, minimum).await;
    let exact = Bought {
        session,
        deal,
        offer: first.clone(),
    };
    let mut bought: Vec<Bought> = bought.into();
    bought.push(exact);
    let own = retired(stand, client, gate, &bought[0], &infos[0], more).await;

    // C6, U4: the application closes each purchased session; its handle takes no further call.
    for deal in &bought {
        assert_eq!(client.close(&deal.session), Ok(()));
        let stream = deal.deal.deal.stream;
        stand.event(stream, "tee.stream.closing", |_| true).await;
        let body = json!({"model":MODEL,"messages":[]});
        let after = ask(client, body, Some(&deal.session)).await;
        assert!(
            matches!(after, Err(Error::UnknownSession)),
            "{}",
            shown(&after)
        );
        assert_eq!(client.close(&deal.session), Err(Error::UnknownSession));
    }
    assert_eq!(
        client.fund(&bought[0].session, more).await,
        Err(Error::UnknownSession)
    );
    *buyer.release.lock().unwrap() = own;
    println!("SDK close");
    Purchases {
        bought,
        stale: infos[1].clone(),
    }
}

/// C1, B4: once the seller of `stale` has left the book, its direct purchase is refused and no
/// order goes out, although another seller's offer is orderable.
pub(super) async fn no_substitute(
    client: &Client,
    gate: &priority::OrderGate,
    stale: OfferInfo,
    other: [u8; 64],
) {
    let before = gate.selections().len();
    let offers = client.offers(MODEL).await.offers;
    assert!(offers
        .iter()
        .all(|o| o.seller_wallet != stale.seller_wallet));
    assert!(offers.iter().any(|o| o.seller_wallet == other));
    let refused = client
        .buy(MODEL, Selection::Direct(Box::new(stale)), Funding::Auto)
        .await;
    assert_eq!(refused, Err(Error::Unavailable));
    assert_eq!(gate.selections().len(), before, "SDK no substitute order");
    println!("SDK no substitute");
}

/// C1, B4, G11: a direct purchase races the withdrawal of its offer. The SDK reads the offer as
/// orderable, its order is held at the wallet until `withdraw` took the offer out of the book, and
/// the Book refuses it natively (`tee.call.failed` 1301 of its W1 ingress nonce). The purchase
/// names that status and orders no other offer, and the order's money is back in the wallet.
pub(super) async fn direct_refused(
    stand: &Stand,
    client: &Arc<Client>,
    gate: &priority::OrderGate,
    stale: OfferInfo,
    withdraw: impl std::future::Future<Output = ()>,
) {
    let orderable = client.offers(MODEL).await.offers.into_iter().any(|offer| {
        offer.seller_wallet == stale.seller_wallet
            && offer.provider == stale.provider
            && offer.rates == stale.rates
    });
    assert!(
        orderable,
        "SDK direct refusal race INCONCLUSIVE: the offer is not orderable before its withdrawal"
    );
    let before = gate.selections().len();
    let (wallet, _) = stand.wallet(BUYER);
    // The balance and the number of the messages that the wallet has signed before it.
    let balance = async || {
        stand.read().await;
        let sent = |e: &&Event| e.source == wallet && e.name == "tee.wallet.sent";
        let signed = stand.seen.lock().unwrap().iter().filter(sent).count();
        let shells = client.wallet().await.1.expect("the wallet's balance");
        (shells, signed as u128)
    };
    gate.hold_next();
    let mut buying = {
        let client = client.clone();
        tokio::spawn(async move {
            let selection = Selection::Direct(Box::new(stale));
            client.buy(MODEL, selection, Funding::Auto).await
        })
    };
    tokio::select! {
        () = gate.held() => {}
        early = &mut buying => panic!(
            "SDK direct refusal race INCONCLUSIVE: the purchase ended before its order: {:?}",
            early.unwrap().err()
        ),
    }
    withdraw.await;
    let (held, earlier) = balance().await;
    gate.release_held();
    let refused = buying.await.unwrap();
    assert_eq!(refused.err(), Some(Error::Refused(1301)));
    let orders = gate.selections();
    assert_eq!(orders.len(), before + 1, "SDK no substitute order");
    let nonce = gate
        .last_nonce()
        .expect("the held order's W1 ingress nonce");
    let no_offer = |data: &Value| data["nonce"] == nonce && data["status"] == 1301;
    stand.event(wallet, "tee.call.failed", no_offer).await;
    // B4, G11: without the return the wallet would lack the order's whole value, beside what the
    // stand takes for each signed message: the wallet can top up another deal meanwhile.
    let (value, (back, signed)) = (orders[before].2, balance().await);
    assert!(
        back + (signed - earlier) * super::EXTERNAL_FUEL + value > held,
        "{held} less {value} left {back}"
    );
    println!("SDK direct refusal race");
}

/// S5, B12, B14: each purchased deal ends with its seller's handover, and the buyer wallet gets
/// the deal's unused money back.
pub(super) async fn settled(stand: &Stand, purchases: &Purchases) {
    let book = stand.book();
    let (buyer_wallet, _) = stand.wallet(BUYER);
    for bought in &purchases.bought {
        let stream = hex::encode(bought.deal.deal.stream);
        let of = |data: &Value| data["stream"] == stream;
        let ended = stand.event(book, "tee.stream.ended", of).await.data;
        assert_eq!(ended["handover"], 1);
        assert_eq!(
            ended["seller_wallet"],
            hex::encode(bought.offer.seller_wallet)
        );
        let back = |data: &Value| data["from"] == stream;
        stand.event(buyer_wallet, "tee.received", back).await;
    }
    println!("SDK settled");
}
