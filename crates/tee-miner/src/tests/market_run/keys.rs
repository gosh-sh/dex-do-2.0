//! W1: the owner of a wallet replaces its operational key while its programs have open work.
use super::*;

/// The seller, which is also the customer of its sandbox, and the buyer get new keys while an answer runs, its bill is
/// not yet on the chain and a rental is paid; then their first keys come back the same way. Nothing is lost and
/// nothing is paid twice.
#[tokio::test]
#[ignore = "tests/e2e/market_run.py runs it over a local stand"]
async fn replaced_keys_of_the_seller_the_buyer_and_the_customer_keep_their_open_work() {
    let stand = Arc::new(Stand::open());
    let chain = stand.clone();
    tokio::spawn(async move { chain.blocks().await });
    let world = Arc::new(SandboxWorld::new(&stand).await);
    *stand.sandbox.lock().unwrap() = Some(world.clone());
    let program = Program::sell(&stand, CUSTOMER_B, &[MODEL]).await;
    let sdk = program.sdk.clone().unwrap();
    assert_eq!(
        sdk.configure_sandboxes(world.config(true)).await,
        Ok(world.config(true))
    );
    let sign = program.side.sign();
    let (seller_wallet, first_key) = stand.wallet(CUSTOMER_B);
    let (buyer, _) = stand.buyer().await;
    let session = "the replaced keys";
    let (deal, first) = dealt(&buyer, sign, session).await;
    let stream = deal.deal.stream;
    assert_eq!(closed(&buyer, &deal, first).await[..2], [1, 200]);
    let access = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let customer = rental_client(&stand, &world, None);
    let request = rental_request(&stand, &world, customer.chain.pubkey, &access).await;
    let order = customer.create(&request, &access).await.unwrap().order;

    // The seller's program and the owner's client know only the replaced key while the answer ends.
    let (n, _, rest) = streaming(&buyer, session).await;
    stand.read().await;
    let bills = stand.sent(stream, "stream.invoice");
    assert_eq!(bills, 1);
    stand.operate(CUSTOMER_B, "user").await;
    stand.operate(BUYER, CUSTOMER_B).await;
    assert_ne!(stand.wallet(CUSTOMER_B).1, first_key);
    rest.bytes().await.unwrap();
    // The owner's client sees the replaced key.
    while !sdk
        .status()
        .await
        .unwrap()
        .signing_status
        .starts_with("signing paused")
    {
        stand.read().await;
    }
    stand.read().await;
    assert_eq!(stand.sent(stream, "stream.invoice"), bills);

    // P3, W1: the program goes on with the new key: the kept bill is paid, once.
    let refresh = async || {
        let key = Zeroizing::new(stand.wallet(CUSTOMER_B).1.to_vec());
        sdk.refresh_wallet_key(key).await.unwrap();
    };
    refresh().await;
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    // C10: the buyer pays for its next request with its new key.
    hold_free_money(&buyer, &deal).await;
    let topped = |view: &View| {
        let of_deal = view.of_deal(deal.book, stream);
        let mut funded = of_deal.filter(|e| e.name == "tee.stream.funded");
        funded.nth(1).map(|_| ())
    };
    seen(&buyer, "the money of `next`", topped).await;
    deal.open.lock().unwrap().remove(&u64::MAX);
    let next = served(&buyer, session).await;
    assert_eq!(closed(&buyer, &deal, next).await[..2], [1, 200]);
    // GOSH Sandbox §5: the customer ends its rental with the new key and gets the rest of its payments once.
    let ended = rental_client(&stand, &world, None)
        .kill(&order)
        .await
        .unwrap();
    assert!(ended.delivered);
    assert_eq!(ended.paid + ended.rent_refund, order.rent);
    stand.read().await;
    let sent = |e: &&Event| {
        e.source == seller_wallet
            && e.name == "tee.wallet.sent"
            && e.data["to"] == hex::encode(order.address)
            && e.data["value"] != "0"
    };
    let events = stand.seen.lock().unwrap().clone();
    // The deploy's reserve and the rent, each paid once.
    let payments: Vec<_> = events.iter().filter(sent).collect();
    let values: Vec<_> = payments.iter().map(|e| e.data["value"].clone()).collect();
    let expected = [order.reserve(), order.rent].map(|value| json!(value.to_string()));
    assert_eq!(values, expected, "{payments:?}");
    let bill: Vec<u128> = [ended.paid, ended.refund]
        .into_iter()
        .filter(|shells| *shells != 0)
        .collect();
    assert_eq!(
        received(&events, seller_wallet, order.address),
        amounts(&bill)
    );
    println!("step 25, new keys");

    // The first keys come back while an answer runs.
    let (n, _, rest) = streaming(&buyer, session).await;
    stand.operate(CUSTOMER_B, CUSTOMER_B).await;
    stand.operate(BUYER, BUYER).await;
    assert_eq!(stand.wallet(CUSTOMER_B).1, first_key);
    rest.bytes().await.unwrap();
    refresh().await;
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    let last = served(&buyer, session).await;
    assert_eq!(closed(&buyer, &deal, last).await[..2], [1, 200]);
    stand.read().await;
    assert_eq!(stand.sent(stream, "stream.invoice"), 5);
    let mut paid = vec![stand.handover_return(stand.slot_backing().await)];
    paid.resize(6, 812 + 2 * 500);
    stand.received(seller_wallet, stream, &paid).await;
    program.task.abort();
    println!("step 25, first keys");
}
