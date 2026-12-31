//! C1, C7, B3: rules of the automatic choice and of the sessions.
use super::*;

/// C7: without a `session_id` the key is the SHA-256 of the first system or
/// developer message and the first non-system message; the hashed bytes are
/// written out here. A later message changes nothing.
#[test]
fn c7_the_implicit_session_key_is_the_hash_of_the_two_first_messages() {
    let key = |text: &str| hex::encode(Sha256::digest(text));
    let both = r#"[{"content":"rules","role":"system"},{"content":"hello","role":"user"}]"#;
    let messages = |list: &str| serde_json::from_str::<Value>(list).unwrap();
    let of = |list: &str| crate::session(&json!({"messages":messages(list)}), None);
    assert_eq!(of(both), key(both));
    let swapped = r#"[{"content":"hello","role":"user"},{"content":"rules","role":"system"},
        {"content":"later","role":"system"},{"content":"more","role":"user"}]"#;
    assert_eq!(
        of(swapped),
        key(both),
        "the first of each kind, in this order"
    );
    let developer = both.replace("system", "developer");
    assert_eq!(of(&developer), key(&developer));
    let user = r#"{"content":"hello","role":"user"}"#;
    assert_eq!(of(&format!("[{user}]")), key(&format!("[null,{user}]")));
    let named = json!({"messages":messages(both),"session_id":"mine"});
    assert_eq!(crate::session(&named, Some("header")), "mine");
}

/// B3: the current offer is the latest stored one unless a deletion names its
/// `signed_at`: a late deletion of the older version leaves the newer one, and
/// one of the newer version removes it.
#[tokio::test]
async fn b3_a_deletion_of_an_older_version_leaves_the_newer_offer_current() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, _) = chain();
    let newer = offer(1, 1_500, NOW - 5);
    store(&chain, &newer);
    let client = client(&chain, disk.path()).await;
    let delete = |signed_at: u64| {
        let data = json!({"seller_wallet":hex::encode([1;64]),
            "provider":hex::encode(digest(BENCH)),"signed_at":signed_at});
        chain.push(book(), "tee.offer.deleted", data);
    };
    delete(cheap.signed_at);
    // The view that shows this later offer has read the deletion before it.
    store(&chain, &offer(3, 9_000, NOW - 4));
    within(async {
        while client.offers(MODEL).await.offers.len() < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let shown = info(&client, 1).await;
    assert_eq!(
        (&shown.rates, shown.expires_at),
        (&newer.rates, newer.expires_at)
    );
    delete(newer.signed_at);
    let left = client.offers(MODEL).await.offers;
    let sellers: Vec<_> = left.iter().map(|offer| offer.seller_wallet).collect();
    assert_eq!(sellers, [[2; 64], [3; 64]]);
}

/// C1: the results of earlier deals are read in the background, and "the
/// choice never waits for them": a new session orders while that read hangs.
#[tokio::test]
async fn c1_a_new_session_orders_while_the_background_read_hangs() {
    let disk = tempfile::tempdir().unwrap();
    let (wallet, client, _) = paced(disk.path()).await;
    client.sort(Some(crate::Sort::Price));
    let chain = &wallet.chain;
    wallet.hold.store(true, SeqCst);
    let reads = chain.event_reads.load(SeqCst);
    let body = json!({"model":MODEL, "messages":[], "session_id":"new"});
    let call = client.chat(body, None);
    tokio::pin!(call);
    within(async {
        tokio::select! {
            answer = &mut call => panic!("{:?}", answer.err()),
            () = wait_orders(chain, 1) => {}
        }
    })
    .await;
    assert_eq!(chain.event_reads.load(SeqCst), reads, "no read has ended");
    assert_eq!(ordered(&orders(chain)[0].2).0, [1; 64]);
}

/// C1: the speed of an answer is 1000 x output / generation_ms: 100 tokens in
/// 500 ms are 200 tokens per second and win the sort by speed against 150
/// tokens in 1000 ms.
#[tokio::test]
async fn c1_the_speed_counts_the_generation_time_of_the_answer() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, first, second) = chain();
    for (at, offer, output, generation_ms) in [(1, &first, 100, 500), (2, &second, 150, 1000)] {
        let mut deal = terms(&Keys::fresh(), offer);
        deal[..32].copy_from_slice(&book()[..32]);
        deal[32] ^= at;
        publish_deployment(&chain, &deal, &offer.rates);
        let closed = json!({"stream":hex::encode(&deal[..64]),"n":1,"status":1,"code":200,
            "output":output,"first_token_ms":400,"generation_ms":generation_ms});
        chain.push(book(), "tee.request.closed", closed);
    }
    let client = client(&chain, disk.path()).await;
    for (seller, speed) in [(1, 200), (2, 150)] {
        let measured = info(&client, seller).await.tokens_per_second.unwrap();
        assert_eq!((measured.median, measured.answers), (speed, 1));
    }
    client.sort(Some(crate::Sort::Speed));
    let body = json!({"model":MODEL, "messages":[], "session_id":"fast"});
    let call = client.chat(body, None);
    tokio::pin!(call);
    within(async {
        tokio::select! {
            answer = &mut call => panic!("{:?}", answer.err()),
            () = wait_orders(&chain, 1) => {}
        }
    })
    .await;
    assert_eq!(ordered(&orders(&chain)[0].2).0, [1; 64]);
}

/// A chain whose offers of the sellers 1 and 2 have these prices in one row.
fn priced(prices: [[u64; 3]; 2]) -> Arc<Recorder> {
    rated(prices.map(|prices| one_row(prices, 4096)))
}

/// A chain whose offers of the sellers 1 and 2 have these rates.
fn rated(rates: [Rates; 2]) -> Arc<Recorder> {
    let (chain, ..) = chain();
    for (seller, rates) in (1..).zip(rates) {
        let mut offer = offer(seller, 0, NOW - 5);
        if rates.text_sha256 == Sha256::digest(ROWS_TEXT)[..] {
            offer.text = ROWS_TEXT.to_vec();
        }
        offer.rates = rates;
        store(&chain, &offer);
    }
    chain
}

/// Starts the purchase, waits until `count` messages went out and leaves the purchase.
async fn ordered_by(
    client: &Arc<Client>,
    chain: &Recorder,
    selection: Selection,
    count: usize,
) -> [u8; 64] {
    let buying = tokio::spawn({
        let client = client.clone();
        async move {
            let amount = Funding::Manual(1_000_000_000_000);
            client.buy(MODEL, selection, amount).await
        }
    });
    let sends = chain.sent(count).await;
    buying.abort();
    let _ = buying.await;
    assert_eq!(sends.len(), count);
    assert_eq!(sends[count - 1].1, "market.order");
    ordered(&sends[count - 1].2).0
}

/// C1 items 5 and 6: the running client draws at random: among free offers of one rank, at one
/// positive price, by the weights of two near prices, and among the equal first of a sort, both
/// sellers are ordered over 64 purchases (a fair draw misses one with the chance 2^-63).
#[tokio::test]
async fn c1_the_running_client_draws_at_random() {
    let one = [1_000_000, 250_000, 2_000_000];
    let near = [1_000_000, 250_000, 2_010_000];
    for (prices, sort) in [
        ([[0; 3]; 2], None),
        ([one, one], None),
        ([one, near], None),
        ([one, one], Some(crate::Sort::Price)),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let chain = priced(prices);
        let client = Arc::new(client(&chain, disk.path()).await);
        client.sort(sort);
        let mut sellers = std::collections::BTreeSet::new();
        for count in 1..=64 {
            sellers.insert(ordered_by(&client, &chain, Selection::Auto, count).await);
        }
        assert_eq!(sellers.len(), 2, "{prices:?} {}", sort.is_some());
    }
}

/// C1, C2 of a direct selection: it takes an offer that its history pauses, but no offer that the
/// buyer's own filter or its protected requirement excludes after it was listed.
#[tokio::test]
async fn c1_a_direct_selection_ignores_the_pause_and_keeps_the_buyers_own_limits() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    // Seller 2 answered ten requests of a stranger's deal.
    let mut compact = terms(&Keys::fresh(), &dear);
    compact[128..192].fill(0x77);
    let deployed = json!({"terms":hex::encode(&compact[32..])});
    chain.push(book(), "tee.stream.deployed", deployed);
    let stream = [&book()[..32], &STREAM[32..]].concat();
    for n in 1..=10 {
        let closed = json!({"stream":hex::encode(&stream),"n":n,"status":1,"code":200,
            "seller_wallet":hex::encode([2; 64]),"amount":"0"});
        chain.push(book(), "tee.request.closed", closed);
    }
    let client = Arc::new(client(&chain, disk.path()).await);
    let selected = info(&client, 1).await;
    let view = client.buyer().read().await;
    let picks = || {
        let choose = client.buyer().chooser(&view, book());
        let chosen = (0..64).filter(|_| choose(&[&cheap, &dear]).unwrap().id() == cheap.id());
        chosen.count()
    };
    // For this request the prices are 1,001,000 and 3,000,000. Without a pause the cheaper seller 1
    // takes nine of ten draws, paused only the recovery's 5 %.
    client.typical_request(Some([1, 0, 0, 0, 1])).unwrap();
    assert!(picks() > 32);
    let failure = (book(), cheap.id(), NOW);
    client
        .buyer()
        .failures
        .lock()
        .unwrap()
        .extend([failure; 10]);
    assert!(picks() < 32);
    let direct = || Selection::Direct(Box::new(selected.clone()));
    assert_eq!(ordered_by(&client, &chain, direct(), 1).await, [1; 64]);
    client.allow(Some(Arc::new(|_, offer, _| offer.seller_wallet != [1; 64])));
    let refused = within(client.buy(MODEL, direct(), Funding::Auto)).await;
    assert_eq!(refused.err(), Some(Error::Unavailable));
    client.allow(None);
    client.require_protected(true);
    let refused = within(client.buy(MODEL, direct(), Funding::Auto)).await;
    assert_eq!(refused.err(), Some(Error::Unavailable));
    assert_eq!(chain.sends().len(), 1);
}

/// B4 of a direct selection: a newer version of the selected offer with another input or cached
/// price or another context length is another offer: nothing is bought. The same terms are.
#[tokio::test]
async fn b4_a_direct_selection_takes_only_the_exact_terms_that_were_listed() {
    for (prices, length, same) in [
        ([1_000_000, 250_000, 2_000_000], 8192, false),
        ([1_000_001, 250_000, 2_000_000], 4096, false),
        ([1_000_000, 250_001, 2_000_000], 4096, false),
        ([1_000_000, 250_000, 2_000_000], 4096, true),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, ..) = chain();
        let client = Arc::new(client(&chain, disk.path()).await);
        let selected = Selection::Direct(Box::new(info(&client, 2).await));
        let mut newer = offer(2, 0, NOW - 5);
        newer.rates = one_row(prices, length);
        store(&chain, &newer);
        client.offers(MODEL).await;
        if same {
            assert_eq!(ordered_by(&client, &chain, selected, 1).await, [2; 64]);
            continue;
        }
        let refused = within(client.buy(MODEL, selected, Funding::Auto)).await;
        assert_eq!(refused.err(), Some(Error::Unavailable), "{prices:?}");
        assert!(chain.sends().is_empty());
    }
}

/// C2: a manually funded purchase is one order of one offer: when the Book refuses the
/// automatically chosen one, the other eligible offer is not ordered.
#[tokio::test]
async fn c2_a_refused_manual_order_of_an_automatic_choice_orders_no_other_offer() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, ..) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    assert_eq!(client.offers(MODEL).await.offers.len(), 2);
    let buying = tokio::spawn({
        let client = client.clone();
        async move {
            let amount = Funding::Manual(1_000_000_000_000);
            client.buy(MODEL, Selection::Auto, amount).await
        }
    });
    chain.sent(1).await;
    let refused = json!({"nonce": 1, "to": hex::encode(book()), "status": 1301});
    chain.push(WALLET, "tee.call.failed", refused);
    tokio::select! {
        bought = buying => assert_eq!(bought.unwrap(), Err(Error::Refused(1301))),
        sends = chain.sent(2) => panic!("a second {}", sends[1].1),
    }
    assert_eq!(chain.sends().len(), 1);
}

/// C11: the client follows the parameters contract and its own deals: on a network that shows
/// only the followed accounts it uses a new tuning and the end of its own deal.
#[tokio::test]
async fn c11_the_client_follows_the_parameters_contract_and_its_own_deals() {
    let disk = tempfile::tempdir().unwrap();
    let (all, _, dear) = chain();
    let events = all.events.lock().unwrap().clone();
    let chain = Arc::new(Recorder {
        events: Mutex::new(events),
        scoped: true,
        ..Default::default()
    });
    let client = client(&chain, disk.path()).await;
    let buyer = client.buyer();
    deal(&client, &chain, disk.path(), "own", None, &dear);
    let open = buyer.deal("own", MODEL).unwrap();
    let view = buyer.read().await;
    assert_eq!(buyer.since(&view), NOW - 1800);
    let mut tuning = all.events.lock().unwrap()[1].data.clone();
    tuning["tuning"]["rank_window_s"] = json!(600);
    chain.push(PARAMS, "tee.params.tuning", tuning);
    chain.push(
        STREAM,
        "tee.stream.closing",
        json!({"requested_at":NOW + 1200}),
    );
    let view = buyer.read().await;
    assert_eq!(buyer.since(&view), NOW - 600);
    buyer.duties(&open, &view).await;
    assert!(buyer.deal("own", MODEL).is_none());
}

/// S5: "the buyer's available funds are the actual balance of its own wallet": the client shows
/// what this read of its own account gives, after an order and after a refund, and none without it.
#[tokio::test]
async fn s5_the_wallet_shows_the_balance_of_its_own_account_at_this_read() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, ..) = chain();
    let client = client(&chain, disk.path()).await;
    for balance in [Some(1_000), Some(400), Some(650), None, Some(650)] {
        *chain.balance.lock().unwrap() = balance;
        chain.balances_of.lock().unwrap().clear();
        assert_eq!(client.wallet().await, (WALLET, balance));
        assert_eq!(*chain.balances_of.lock().unwrap(), [WALLET]);
    }
}

/// Paid answers of `offer` in an ended deal of the wallet `buyer`: their input, cached input and
/// output tokens.
fn paid(chain: &Recorder, buyer: [u8; 64], offer: &Offer, answers: &[[u64; 3]]) {
    let mut deal = terms(&Keys::fresh(), offer);
    deal[..32].copy_from_slice(&book()[..32]);
    let events = chain.events.lock().unwrap().len() as u64;
    deal[32..40].copy_from_slice(&events.to_be_bytes());
    deal[128..192].copy_from_slice(&buyer);
    publish_deployment(chain, &deal, &offer.rates);
    let stream = hex::encode(&deal[..64]);
    let ended = json!({"stream":stream,"handover":1});
    chain.push(book(), "tee.stream.ended", ended);
    for (n, [input, cached, output]) in (1..).zip(answers) {
        let closed = json!({"stream":stream,"n":n,"status":1,"code":200,
            "amount":"1","input":input,"cached":cached,"output":output,"write_short":0,"write_long":0});
        chain.push(book(), "tee.request.closed", closed);
    }
}

/// The sellers that the running client takes in 64 choices by price: more than one only at an equal
/// price.
async fn by_price(client: &Client) -> Vec<u8> {
    client.sort(Some(crate::Sort::Price));
    let view = client.buyer().read().await;
    let offers = client
        .buyer()
        .eligible(&view, MODEL, &Value::Null, None, false);
    let offers: Vec<&Offer> = offers.iter().collect();
    let choose = client.buyer().chooser(&view, book());
    let chosen = (0..64).map(|_| choose(&offers).unwrap().seller_wallet[0]);
    let chosen: std::collections::BTreeSet<_> = chosen.collect();
    chosen.into_iter().collect()
}

/// C1 step 4: without a stated request the offers compete by what 8,000 uncached input, 80,000
/// cached input and 1,000 output tokens cost. Each price alone decides, and the seller with the
/// lower highest price does not win by that. An offer that cannot hold this request competes too:
/// all of these have a context length of 4,096.
#[tokio::test]
async fn c1_the_typical_request_counts_every_price() {
    let base = [1_000_000, 250_000, 4_000_000];
    for (first, second, cheaper) in [
        ([1_000_001, 250_000, 4_000_000], base, vec![2]),
        ([1_000_000, 250_001, 4_000_000], base, vec![2]),
        ([1_000_000, 250_000, 4_000_001], base, vec![2]),
        // One unit more for the input costs as much as 8 for the output, one more for the cached
        // input as much as 10 for the input.
        (
            [1_000_001, 250_000, 4_000_000],
            [1_000_000, 250_000, 4_000_008],
            vec![1, 2],
        ),
        (
            [1_000_000, 250_001, 4_000_000],
            [1_000_010, 250_000, 4_000_000],
            vec![1, 2],
        ),
        // The lower highest price: 100,000 against 32,000.
        (
            [4_000_000, 800_000, 4_000_000],
            [1_000_000, 150_000, 12_000_000],
            vec![2],
        ),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let chain = priced([first, second]);
        let client = client(&chain, disk.path()).await;
        assert_eq!(by_price(&client).await, cheaper, "{first:?} {second:?}");
    }
}

const ROWS_TEXT: &[u8] = br#"{"op":["/chat/completions"],"cache_s":[300,3600]}"#;

/// Rates with the rows `(up_to, [input, cached, write_short, write_long, output])`.
fn rows(rows: &[(u32, [u64; 5])]) -> Rates {
    Rates::chat(Sha256::digest(ROWS_TEXT).into(), rows)
}

/// C1 step 4: `TYPICAL_REQUEST` reads 80,000 tokens from the cache, writes 5,000 for the short and
/// 1,000 for the long time and has 2,000 other input and 1,000 output tokens. Its input of 88,000
/// selects the row; an offer whose last row is shorter counts with its last row, and a write price
/// below the input price counts as the input price.
#[tokio::test]
async fn c1_the_typical_request_counts_the_writes_in_the_row_of_its_input() {
    const BASE: [u64; 5] = [1_000_000, 250_000, 1_250_000, 2_000_000, 4_000_000];
    let with = |at: usize, price: u64| {
        let mut prices = BASE;
        prices[at] = price;
        prices
    };
    let (low, high) = ([1, 1, 1, 1, 1], [9_000_000; 5]);
    let base = [(4_096, BASE)];
    let cases: [(Vec<_>, Vec<_>, &[u8]); 12] = [
        // Each price alone decides.
        (vec![(4_096, with(0, 1_000_001))], base.into(), &[2]),
        (vec![(4_096, with(1, 250_001))], base.into(), &[2]),
        (vec![(4_096, with(2, 1_250_001))], base.into(), &[2]),
        (vec![(4_096, with(3, 2_000_001))], base.into(), &[2]),
        (vec![(4_096, with(4, 4_000_001))], base.into(), &[2]),
        // One unit more for a short write costs as much as 5 for a long one.
        (
            vec![(4_096, with(2, 1_250_001))],
            vec![(4_096, with(3, 2_000_005))],
            &[1, 2],
        ),
        // The write prices 0 and 1,000,000 are the same at an input price of 1,000,000.
        (
            vec![(4_096, [1_000_000, 250_000, 0, 0, 4_000_000])],
            vec![(4_096, [1_000_000, 250_000, 1_000_000, 1_000_000, 4_000_000])],
            &[1, 2],
        ),
        // The row of 88,000 input tokens is the one up to 88,000 and not the one up to 87,999.
        (vec![(88_000, BASE), (200_000, high)], base.into(), &[1, 2]),
        (vec![(87_999, low), (200_000, BASE)], base.into(), &[1, 2]),
        (
            vec![(100, high), (87_999, low), (88_000, BASE)],
            base.into(),
            &[1, 2],
        ),
        // Every row is shorter: the last one counts.
        (
            vec![(100, low), (1_000, high), (4_096, BASE)],
            base.into(),
            &[1, 2],
        ),
        (vec![(100, high), (4_096, low)], base.into(), &[1]),
    ];
    for (first, second, cheaper) in cases {
        let disk = tempfile::tempdir().unwrap();
        let chain = rated([rows(&first), rows(&second)]);
        let client = client(&chain, disk.path()).await;
        assert_eq!(by_price(&client).await, cheaper, "{first:?} {second:?}");
    }
}

/// C1 steps 4 and 5: only an offer whose every price in every row is 0 is free. One whose typical
/// request costs nothing because another row or another kind of token has the price costs one
/// millionth of a base unit, as much as one with such a price for its only output token.
#[test]
fn c1_an_offer_with_any_price_is_not_free() {
    let free = || rows(&[(100, [0; 5]), (4_096, [0; 5])]);
    let request = [1, 0, 0, 0, 1];
    for paid in [
        rows(&[(100, [0; 5]), (4_096, [0, 0, 0, 0, 1])]),
        rows(&[(100, [0; 5]), (4_096, [9, 0, 0, 0, 0])]),
        rows(&[(4_096, [0, 0, 0, 7, 0])]),
        rows(&[(4_096, [0, 0, 7, 0, 0])]),
    ] {
        for drawn in [0.0, 0.5, 0.99] {
            let chosen = typical_choice([paid.clone(), free()], request, None, drawn);
            assert_eq!(chosen, 2, "{paid:?}");
        }
        let least = rows(&[(4_096, [0, 0, 0, 0, 1])]);
        let cells = [0.1, 0.3, 0.7, 0.9].into_iter();
        let first = cells.filter(|cell| {
            typical_choice([paid.clone(), least.clone()], request, None, *cell) == 1
        });
        assert_eq!(first.count(), 2, "equal weights: {paid:?}");
    }
}

/// C1, B2: an offer has the terms of its event and the endpoint of the event's part, which the event
/// names by its digest; an event with another endpoint, or without one, shows no offer.
#[test]
fn b2_an_offer_has_the_terms_of_its_event_and_its_endpoint() {
    let base = [1_000_000, 250_000, 1_250_000, 2_000_000, 4_000_000];
    for rates in [
        rows(&[(4_096, base)]),
        rows(&[(100, base), (4_096, base)]),
        rows(&[(100, base), (200, base), (4_096, base)]),
    ] {
        let mut sold = offer(1, 0, NOW - 5);
        sold.text = ROWS_TEXT.to_vec();
        sold.rates = rates;
        let chain = Recorder::default();
        store(&chain, &sold);
        let data = chain.events.lock().unwrap().last().unwrap().data.clone();
        let shown = Offer::stored(&data).unwrap();
        assert_eq!(shown.rates, sold.rates);
        assert_eq!(shown.text, sold.text);
        assert_eq!(shown.miner_pubkey, sold.miner_pubkey);
        assert!(shown.candidate(NOW));
        for name in ["rates_sha256", "list", "provider"] {
            let bytes = data[name].as_str().unwrap().len() / 2;
            for at in 0..bytes {
                let mut raw = hex::decode(data[name].as_str().unwrap()).unwrap();
                raw[at] ^= 1;
                let mut other = data.clone();
                other[name] = json!(hex::encode(raw));
                assert!(Offer::stored(&other).is_none(), "{name} {at}");
            }
        }
        let reference = hex::decode(data["provider"].as_str().unwrap()).unwrap();
        for at in 0..reference.len() {
            let mut raw = reference.clone();
            raw[at] ^= 1;
            let mut other = data.clone();
            other["provider"] = json!(hex::encode(raw));
            assert!(Offer::stored(&other).is_none(), "provider {at}");
        }
        let mut forged = data.clone();
        forged["endpoint"] = json!("https://another.example.com/v1");
        assert!(Offer::stored(&forged).is_none());
    }
}

/// B5, C2: an order waits for the `tee.stream.rates` of its deal, and a deal whose rates have one
/// other number than the offer is closed and never used.
#[tokio::test]
async fn c2_a_deal_with_other_rates_than_its_offer_is_closed() {
    let base = [1_000_000, 250_000, 1_250_000, 2_000_000, 4_000_000];
    let offered = rows(&[(100, base), (4_096, base)]);
    let mut other = vec![rows(&[(4_096, base)])];
    for at in 0..offered.to_bytes().len() {
        let mut raw = offered.to_bytes();
        raw[at] ^= 1;
        other.extend(Rates::from_bytes(&raw));
    }
    assert!(other.len() > 60, "{}", other.len());
    for rates in other.into_iter().chain([offered.clone()]) {
        let disk = tempfile::tempdir().unwrap();
        let (chain, ..) = chain();
        let mut dear = offer(2, 0, NOW - 5);
        dear.text = ROWS_TEXT.to_vec();
        dear.rates = offered.clone();
        store(&chain, &dear);
        let client = client(&chain, disk.path()).await;
        let buyer = client.buyer().clone();
        let ordered = dear.clone();
        let purchase = tokio::spawn(async move {
            let key = ("rates".into(), MODEL.into());
            buyer.order(&key, &ordered).await
        });
        wait_orders(&chain, 1).await;
        let kept = Kept::read(disk.path()).remove(0);
        // The S1 has the offered rates: only the event differs.
        let s1 = original_terms(&kept.keys, &dear);
        let (book_address, package) = (tee_market_api::Address(book()), [0x31; 32]);
        let stream = tee_market_api::k1::stream(&book_address, &package, 1, &s1).0;
        let init = tee_market_api::k1::stream_init(&s1);
        *chain.opening.lock().unwrap() = Some((package, init));
        let compact = crate::compact_terms(stream, 1, &s1).unwrap();
        let deployed = json!({"terms":hex::encode(&compact[32..])});
        chain.push(book(), "tee.stream.deployed", deployed);
        let handover = signed_handover(stream, &kept.keys, 2);
        chain.push(stream, "tee.stream.handover", handover);
        for _ in 0..3 {
            client.buyer().read().await;
            tokio::task::yield_now().await;
        }
        assert!(!purchase.is_finished(), "a deal without its rates");
        assert!(client.buyer().deals.lock().unwrap().is_empty());
        publish_rates(&chain, &stream, &rates);
        let deal = within(purchase).await.unwrap();
        assert_eq!(deal.is_some(), rates == offered, "{rates:?}");
        if rates != offered {
            assert_eq!(within(chain.sent(2)).await[1].1, "stream.close");
        }
    }
}

/// G3, C2: the money of a deal with two rows covers the dearest request of the whole context
/// length, counted by hand. Up to 100 input tokens the write price of 3 is above the output price
/// of 2: 100 x 3 + 100 x 2 = 500. Up to 200 the output price of 8 is above the write price of 4, so
/// the dearest input is the smallest: 101 x 4 + 99 x 8 = 1,196. With `max_tokens` 50 the two are
/// 100 x 3 + 50 x 2 = 400 and 150 x 4 + 50 x 8 = 1,000.
#[test]
fn g3_a_request_reserves_the_dearest_row_of_the_deal() {
    const M: u64 = 1_000_000;
    let rates = rows(&[
        (100, [M, 0, 3 * M, 2 * M, 2 * M]),
        (200, [2 * M, 0, 2 * M, 4 * M, 8 * M]),
    ]);
    assert_eq!(crate::reserve(&rates, None), 1_196);
    assert_eq!(crate::reserve(&rates, Some(200)), 1_196);
    assert_eq!(crate::reserve(&rates, Some(50)), 1_000);
    // Above the context length, which the seller refuses.
    assert_eq!(crate::reserve(&rates, Some(201)), 1_196);
    // The commission of 1 % of 1,196 rounds up to 12.
    // G8, S3: the deal also pays for the Book's report of the request.
    let report = Fees::market().report(&rates, 1, false);
    let money = crate::Money::new(rates, 100, &Fees::market());
    let payout = tee_market_api::PAYOUT_FEE;
    assert_eq!(money.cost(None), 1_196 + 12 + payout + report);
}

/// T 12.3: the certificate of the request of a deal: each number at its place, the lines of the
/// price list in their order, and none in a refusal.
#[test]
fn t12_3_the_buyer_reads_every_number_of_a_certificate() {
    let miner = SigningKey::from_bytes(&[9; 32]);
    let deal = crate::Deal {
        stream: STREAM,
        model: MODEL.into(),
        miner: miner.verifying_key().to_bytes(),
        tls_spki_sha256: TLS,
        keys: Keys::fresh(),
    };
    let read = |magic: &[u8], counts: &[(u16, u32)], status: u8| {
        let context = [b"tee-market/v1/context ".as_slice(), &STREAM, &[0; 7], &[7]].concat();
        let mut preimage = magic.to_vec();
        preimage.extend(miner.verifying_key().to_bytes());
        preimage.extend(Sha256::digest(context));
        preimage.extend(Sha256::digest(MODEL));
        for number in [11u32, 12] {
            preimage.extend(number.to_be_bytes());
        }
        preimage.extend([status, 0x01, 0xf6]);
        preimage.extend((counts.len() as u16).to_be_bytes());
        for (line, count) in counts {
            preimage.extend(line.to_be_bytes());
            preimage.extend(count.to_be_bytes());
        }
        let sig = miner.sign(&Sha256::digest(&preimage)).to_bytes();
        let cert = json!({"preimage":hex::encode(preimage),"sig":hex::encode(sig)});
        let cert = deal.certificate(7, &cert)?;
        assert_eq!((cert.first_token_ms, cert.generation_ms), (11, 12));
        assert_eq!((cert.status, cert.code), (status, 502));
        Ok(tee_miner_provider_api::prices::pairs(&cert.usage))
    };
    const MOST: u32 = u32::MAX;
    for counts in [
        vec![(0, 100), (4, 5)],
        vec![(0, 10), (1, 50), (2, 30), (3, 20), (4, 5)],
        vec![(7, MOST), (u16::MAX, MOST)],
        vec![],
    ] {
        for status in [1, 6] {
            assert_eq!(read(b"TMU5", &counts, status), Ok(counts.clone()));
        }
        assert_eq!(read(b"TMU4", &counts, 1), Err("preimage"));
        assert_eq!(read(b"TMU5", &counts, 2), Err("preimage"));
    }
    // The lines rise and each one counts something.
    for counts in [[(4, 1), (0, 1)], [(1, 1), (1, 1)], [(0, 0), (4, 1)]] {
        assert_eq!(read(b"TMU5", &counts, 1), Err("preimage"), "{counts:?}");
    }
    for status in 3..=5 {
        assert_eq!(read(b"TMU5", &[], status), Ok(vec![]));
        assert_eq!(read(b"TMU5", &[(0, 1)], status), Err("preimage"));
    }
}

/// C1 step 4: no results move the comparison, neither those of other buyers nor the buyer's own.
/// In the first row the results make an offer look cheap that costs 220 times as much as the other.
/// In the second row seller 1 is cheaper for requests like those in the results.
#[tokio::test]
async fn c1_no_results_move_the_comparison() {
    for (prices, results) in [
        (
            [[50_000_000, 50_000_000, 1], [1_000_000, 100_000, 4_000_000]],
            [1, 0, 500],
        ),
        (
            [
                [2_000_000, 500_000, 4_000_000],
                [1_000_000, 500_000, 8_000_000],
            ],
            [500, 0, 500],
        ),
    ] {
        for buyer in [None, Some(WALLET), Some([0x77; 64])] {
            let disk = tempfile::tempdir().unwrap();
            let chain = priced(prices);
            for seller in buyer.map_or(0..0, |_| 1..4) {
                let seller = offer(seller, 0, NOW - 5);
                paid(&chain, buyer.unwrap(), &seller, &[results; 3]);
            }
            let client = client(&chain, disk.path()).await;
            assert_eq!(by_price(&client).await, [2], "{prices:?} {buyer:?}");
        }
    }
}

/// C1 step 4: the application's own typical request takes the place of `TYPICAL_REQUEST` and
/// leaves out an offer whose context length is one token too short. One that could cost nothing at
/// an offer that is not free is refused and changes nothing.
#[tokio::test]
async fn c1_the_application_states_its_typical_request() {
    let disk = tempfile::tempdir().unwrap();
    // 60,000 against 57,000.
    let chain = priced([
        [2_000_000, 500_000, 4_000_000],
        [1_000_000, 500_000, 9_000_000],
    ]);
    let client = client(&chain, disk.path()).await;
    assert_eq!(by_price(&client).await, [2]);
    // 3,000 against 5,000.
    client.typical_request(Some([500, 0, 0, 0, 500])).unwrap();
    assert_eq!(by_price(&client).await, [1]);
    for wrong in [
        [0, 0, 0, 0, 1],
        [5, 5, 0, 0, 1],
        [5, 0, 5, 0, 1],
        [5, 0, 0, 5, 1],
        [5, 1, 2, 2, 1],
        [5, 6, 0, 0, 1],
        [5, 2, 2, 2, 1],
        [5, u32::MAX, u32::MAX, u32::MAX, 1],
        [5, 0, 0, 0, 0],
    ] {
        let refused = client.typical_request(Some(wrong));
        assert_eq!(refused, Err(Error::Invalid), "{wrong:?}");
    }
    assert_eq!(by_price(&client).await, [1]);
    client.typical_request(Some([2_000, 0, 0, 0, 50])).unwrap();
    assert_eq!(by_price(&client).await, [2]);
    // The cached part counts at its own price: 1,350 against 1,500.
    client
        .typical_request(Some([2_000, 1_900, 0, 0, 50]))
        .unwrap();
    assert_eq!(by_price(&client).await, [1]);
    client.typical_request(None).unwrap();
    assert_eq!(by_price(&client).await, [2]);
    // Both offers have a context length of 4,096.
    client
        .typical_request(Some([4_000, 500, 500, 500, 96]))
        .unwrap();
    assert_eq!(client.offers(MODEL).await.offers.len(), 2);
    for long in [
        [4_000, 500, 500, 500, 97],
        [88_000, 80_000, 5_000, 1_000, 1_000],
        [u32::MAX, 0, 0, 0, u32::MAX],
    ] {
        client.typical_request(Some(long)).unwrap();
        assert!(client.offers(MODEL).await.offers.is_empty(), "{long:?}");
    }
    client.typical_request(None).unwrap();
    assert_eq!(client.offers(MODEL).await.offers.len(), 2);
}

/// C1 steps 4 to 6 with the typical request `typical` and `drawn` for every draw.
fn typical_choice(
    rates: [Rates; 2],
    typical: [u32; 5],
    sort: Option<crate::Sort>,
    drawn: f64,
) -> u8 {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let [first, second] = rates;
    let offers = [(1, first), (2, second)].map(|(seller, rates)| Offer {
        rates,
        ..offer(seller, 0, NOW)
    });
    let medians = crate::Medians {
        typical: Some(typical),
        ..Default::default()
    };
    let none = std::collections::BTreeMap::new();
    let offers = [&offers[0], &offers[1]];
    let chosen = crate::choose(&offers, &none, &tuning, sort, &medians, || drawn);
    chosen.unwrap().seller_wallet[0]
}

/// C1 steps 4 and 5: the cost of the typical request is not rounded and has no largest value, the
/// draw takes it as the price, and only an offer without any price is free.
#[test]
fn c1_the_cost_of_the_typical_request_is_exact() {
    const MOST: u64 = u64::MAX;
    // The largest request: 2^32 - 1 input tokens and as many output tokens.
    const LARGEST: [u32; 5] = [u32::MAX - 3, 1, 1, 1, u32::MAX];
    let rows = |prices: [[u64; 3]; 2]| prices.map(|prices| one_row(prices, 4096));
    for (prices, typical) in [
        // 100 against 101 millionths of a base unit.
        ([[1, 1, 2], [1, 1, 1]], [99, 0, 0, 0, 1]),
        ([[MOST; 3], [MOST, MOST, MOST - 1]], LARGEST),
    ] {
        for drawn in [0.0, 0.5, 0.99] {
            let chosen = typical_choice(rows(prices), typical, Some(crate::Sort::Price), drawn);
            assert_eq!(chosen, 2, "{prices:?}");
        }
    }
    // The weights 1/price² of the costs 1,000 and 2,000 are 4 to 1; those of the largest costs are
    // almost equal.
    let count = |prices, typical| {
        let cells = (0..5).map(|cell| (f64::from(cell) + 0.5) / 5.0);
        let chosen = cells.filter(|cell| typical_choice(rows(prices), typical, None, *cell) == 1);
        chosen.count()
    };
    assert_eq!(count([[4, 1, 6], [8, 2, 12]], [100, 300, 0, 0, 50]), 4);
    let near = count([[MOST; 3], [MOST, MOST, MOST - 1]], LARGEST);
    assert!([2, 3].contains(&near), "{near}");
    for drawn in [0.0, 0.5, 0.99] {
        for paid in [[0, 0, 1], [1, 0, 0], [1, 1, 0]] {
            let chosen = typical_choice(rows([paid, [0; 3]]), [1, 1, 0, 0, 1], None, drawn);
            assert_eq!(chosen, 2, "{paid:?}");
        }
    }
}

/// C1 step 5: also among many offers whose prices have a very long common denominator each one has
/// the share 1/price² of the draw: a draw in the middle of its share takes it.
#[test]
fn c1_the_draw_among_many_different_prices_keeps_every_share() {
    let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
        "margin_points":5},"recovery_share_percent":5});
    let offers: Vec<Offer> = (0..200u64)
        .map(|n| Offer {
            seller_wallet: [n as u8; 64],
            rates: one_row(
                [1_000_003 + 7_919 * n, 100_003 + 1_009 * n, u64::MAX - n],
                4096,
            ),
            ..offer(1, 0, NOW)
        })
        .collect();
    let medians = crate::Medians {
        typical: Some([1_500, 500, 0, 0, 0]),
        ..Default::default()
    };
    let none = std::collections::BTreeMap::new();
    let offers: Vec<&Offer> = offers.iter().collect();
    let price = |n: usize| {
        let price = |kind: usize| offers[n].rates.lines[kind].price;
        (1_500 * price(0) + 500 * price(1)) as f64
    };
    let weights: Vec<f64> = (0..200).map(|n| 1e18 / price(n).powi(2)).collect();
    let mut before = 0.0;
    for (n, weight) in weights.iter().enumerate() {
        let drawn = (before + weight / 2.0) / weights.iter().sum::<f64>();
        let chosen = crate::choose(&offers, &none, &tuning, None, &medians, || drawn);
        assert_eq!(usize::from(chosen.unwrap().seller_wallet[0]), n);
        before += weight;
    }
}

/// C1 steps 2 and 3: the median of the other offers leaves out one value of the offer itself, also
/// when others have an equal one in other numbers.
#[test]
fn c1_the_median_of_the_others_leaves_out_one_own_value() {
    let all = [(1, 2), (2, 4), (0, 3), (3, 4), (3, 6), (1, 5)];
    let all = all.map(|(a, b): (u32, u32)| (a.into(), b.into()));
    for count in 0..=all.len() {
        let sorted = crate::sorted(all[..count].iter().cloned());
        let whole = crate::median(all[..count].iter().cloned());
        assert_eq!(crate::median_without(&sorted, None), whole);
        for own in 0..count {
            let others = (0..count).filter(|other| *other != own);
            let expected = crate::median(others.map(|other| all[other].clone()));
            let found = crate::median_without(&sorted, Some(&all[own]));
            let equal = match (&found, &expected) {
                (Some(found), Some(expected)) => crate::compare(found, expected).is_eq(),
                (found, expected) => found.is_none() && expected.is_none(),
            };
            assert!(equal, "{own} of {count}: {found:?}, {expected:?}");
        }
    }
}

/// C1, T §12.3: 800 tokens in 4,000 ms are 200 tokens per second. A certificate whose
/// `generation_ms` is 0 has no speed: it is no answer of the median, and an offer that has only
/// such ones has none.
#[tokio::test]
async fn c1_an_answer_without_generation_time_has_no_speed() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, first, second) = chain();
    for (at, offer, generation_ms) in [(1, &first, 4000), (2, &first, 0), (3, &second, 0)] {
        let mut deal = terms(&Keys::fresh(), offer);
        deal[..32].copy_from_slice(&book()[..32]);
        deal[32] ^= at;
        publish_deployment(&chain, &deal, &offer.rates);
        let closed = json!({"stream":hex::encode(&deal[..64]),"n":1,"status":1,"code":200,
            "output":800,"first_token_ms":400,"generation_ms":generation_ms});
        chain.push(book(), "tee.request.closed", closed);
    }
    let client = client(&chain, disk.path()).await;
    let measured = info(&client, 1).await.tokens_per_second.unwrap();
    assert_eq!((measured.median, measured.answers), (200, 1));
    let without = info(&client, 2).await;
    assert!(without.tokens_per_second.is_none());
    assert_eq!(without.first_token_ms.unwrap().answers, 1);
}

#[tokio::test]
async fn only_the_named_seller_endpoint_and_version_disappear_on_deletion() {
    for latest_deleted in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, ..) = chain();
        chain
            .events
            .lock()
            .unwrap()
            .retain(|e| e.name != "tee.offer.stored");
        store(&chain, &offer(1, 10, NOW - 10));
        let delete = |seller, provider: &str, version| {
            chain.push(
                book(),
                "tee.offer.deleted",
                json!({
                    "seller_wallet": hex::encode([seller; 64]),
                    "provider":hex::encode(digest(provider)), "signed_at":version
                }),
            );
        };
        let latest = offer(1, 12, NOW - 1);
        store(&chain, &latest);
        delete(1u8, BENCH, NOW - 10);
        let mut other = offer(1, 10, NOW - 10);
        other.provider = "https://second.example/v1".into();
        store(&chain, &other);
        delete(1, &other.provider, NOW - 10);
        store(&chain, &offer(3, 10, NOW - 5));
        delete(1, BENCH, NOW - 5);
        if latest_deleted {
            delete(1, BENCH, NOW - 1);
        }
        let client = client(&chain, disk.path()).await;
        let view = client.buyer().read().await;
        let mut live = client
            .buyer()
            .eligible(&view, MODEL, &Value::Null, None, false)
            .into_iter()
            .map(|offer| {
                (
                    offer.seller_wallet[0],
                    offer.provider,
                    offer.signed_at,
                    offer.rates.lines[4].price,
                )
            })
            .collect::<Vec<_>>();
        live.sort();
        let mut expected = vec![(3, BENCH.to_string(), NOW - 5, 10)];
        if !latest_deleted {
            expected.insert(0, (1, BENCH.to_string(), NOW - 1, 12));
        }
        assert_eq!(live, expected);
    }
}

#[tokio::test]
async fn equal_context_limits_count_every_cache_write_and_the_output() {
    let disk = tempfile::tempdir().unwrap();
    let chain = rated([
        rows(&[(15_000, [100, 10, 125, 200, 400])]),
        rows(&[(15_000, [50, 40, 0, 0, 100])]),
    ]);
    let mut free = offer(3, 0, NOW - 1);
    free.text = ROWS_TEXT.to_vec();
    free.rates = rows(&[(14_999, [0; 5])]);
    store(&chain, &free);
    let client = client(&chain, disk.path()).await;
    for (usage, eligible, best) in [
        ([10_000, 0, 0, 0, 5_000], vec![1, 2], 2),
        ([10_000, 9_000, 500, 499, 1], vec![1, 2, 3], 3),
    ] {
        client.typical_request(Some(usage)).unwrap();
        let view = client.buyer().read().await;
        let mut actual = client
            .buyer()
            .eligible(&view, MODEL, &Value::Null, None, false)
            .into_iter()
            .map(|offer| offer.seller_wallet[0])
            .collect::<Vec<_>>();
        actual.sort();
        assert_eq!(actual, eligible);
        assert_eq!(by_price(&client).await, [best]);
    }
    for bad in [[10_000, 9_000, 500, 500, 1], [10_000, 0, 0, 0, 0]] {
        assert_eq!(client.typical_request(Some(bad)), Err(Error::Invalid));
    }
}

#[tokio::test]
async fn the_buyers_six_filters_select_exact_origins_and_endpoints_before_ranking() {
    const SITE: &str = "https://api.a.example";
    const URL: &str = "https://api.a.example/v1";
    let disk = tempfile::tempdir().unwrap();
    let (chain, ..) = chain();
    chain
        .events
        .lock()
        .unwrap()
        .retain(|e| e.name != "tee.offer.stored");
    let endpoints = [
        URL,
        "https://api.a.example/openai",
        "https://api.a.example:8443/v1",
        "https://xapi.a.example/v1",
        "https://api.a.example.evil.example/v1",
        "https://evil.example/api.a.example",
    ];
    let mut ranks = std::collections::BTreeMap::new();
    for (seller, endpoint) in (1u8..).zip(endpoints) {
        let (price, rank, length) = if seller == 1 {
            (9, 3, 64_000)
        } else {
            (11, 1, 16_000)
        };
        let mut item = offer(seller, price, NOW - 1);
        item.provider = endpoint.to_owned();
        item.rates = one_row([price; 3], length);
        store(&chain, &item);
        ranks.insert(item.seller_wallet, rank);
    }
    let client = client(&chain, disk.path()).await;
    let filters: [(crate::Allow, &[u8]); 6] = [
        (
            Arc::new(|_, o, _| crate::origin(&o.provider) == Some(SITE)),
            &[1, 2],
        ),
        (
            Arc::new(|_, o, _| crate::origin(&o.provider) != Some(SITE)),
            &[3, 4, 5, 6],
        ),
        (Arc::new(|_, o, _| o.provider == URL), &[1]),
        (Arc::new(|_, o, _| o.rates.lines[4].price <= 10), &[1]),
        (Arc::new(move |_, o, _| ranks[&o.seller_wallet] >= 2), &[1]),
        (Arc::new(|_, o, _| o.rates.context_length() >= 32_000), &[1]),
    ];
    for (filter, expected) in filters {
        client.allow(Some(filter));
        let mut shown = client
            .offers(MODEL)
            .await
            .offers
            .into_iter()
            .map(|o| o.seller_wallet[0])
            .collect::<Vec<_>>();
        shown.sort();
        assert_eq!(shown, expected);
    }
}

#[test]
fn the_two_write_prices_determine_the_winners_at_the_cost_boundary() {
    let prices = [[100, 10, 125, 200, 400], [50, 40, 0, 0, 100]];
    for (usage, costs) in [
        ([10_000, 0, 0, 0, 5_000], [3_000_000, 1_000_000]),
        ([1, 9_000, 500, 499, 1], [252_800, 410_100]),
    ] {
        for (rate, expected) in prices.into_iter().zip(costs) {
            // An independent offer charges one unit per input and varies its output price.
            let output = u64::from(usage[4]);
            let boundary = (expected - 10_000) / output;
            assert_eq!(10_000 + output * boundary, expected);
            for (price, winner) in [(boundary - 1, 2), (boundary + 1, 1)] {
                let pair = [rate, [1, 1, 1, 1, price]].map(|row| rows(&[(15_000, row)]));
                assert_eq!(
                    typical_choice(pair, usage, Some(crate::Sort::Price), 0.5),
                    winner
                );
            }
        }
    }
}

#[tokio::test]
async fn the_ended_event_does_not_make_an_in_flight_refund_spendable() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, first, ..) = chain();
    *chain.balance.lock().unwrap() = Some(400);
    let buyer = client(&chain, disk.path()).await;
    assert_eq!(buyer.wallet().await, (WALLET, Some(400)));
    paid(&chain, WALLET, &first, &[]);
    let view = buyer.buyer().read().await;
    assert!(view.events.iter().any(|e| e.name == "tee.stream.ended"));
    assert_eq!(buyer.wallet().await, (WALLET, Some(400)));
    *chain.balance.lock().unwrap() = Some(650);
    assert_eq!(buyer.wallet().await, (WALLET, Some(650)));
}

#[tokio::test]
async fn the_latest_parameters_event_changes_the_choice_of_the_next_sessions() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let sdk = client(&chain, disk.path()).await;
    let buyer = sdk.buyer();
    let mut parameters = chain.events.lock().unwrap()[1].data.clone();
    parameters["tuning"]["recovery_share_percent"] = json!(10);
    parameters["tuning"]["pause_threshold"]["min_requests"] = json!(10);
    chain.push(PARAMS, "tee.params.tuning", parameters);
    let view = buyer.read().await;
    let current = view.value(PARAMS, "tuning");
    assert_eq!(current["recovery_share_percent"], 10);
    let rows = [(1, 5), (2, 4), (3, 5), (4, 9)].map(|(seller, cost)| offer(seller, cost, NOW));
    let refs = rows.iter().collect::<Vec<_>>();
    let results = std::collections::BTreeMap::from([
        (rows[0].id(), vec![false; 10]),
        (rows[1].id(), vec![true; 10]),
        (rows[2].id(), vec![false; 10]),
        (rows[3].id(), vec![true; 9]),
    ]);
    let medians = crate::Medians {
        typical: Some([0, 0, 0, 0, 1]),
        minimum: Some(60),
        speeds: std::collections::BTreeMap::from([(rows[2].id(), (crate::fraction(59, 1), 10))]),
        ..Default::default()
    };
    let mut counts = [0; 4];
    for i in 0..100_000 {
        let mut draws = [
            (f64::from(i) + 0.5) / 100_000.0,
            (f64::from((i / 2) % 106) + 0.5) / 106.0,
            if i % 2 == 0 { 0.25 } else { 0.75 },
        ]
        .into_iter();
        let chosen = crate::choose(&refs, &results, current, None, &medians, || {
            draws.next().unwrap()
        })
        .unwrap();
        let index = rows.iter().position(|o| o.id() == chosen.id()).unwrap();
        counts[index] += 1;
    }
    assert_eq!((counts[1], counts[2]), (5000, 5000));
    assert_eq!(counts[0] + counts[3], 90000);
    assert!(counts[3] > 0);
}

#[tokio::test]
async fn the_tenth_result_is_classified_by_status_and_only_then_by_code() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let sdk = client(&chain, disk.path()).await;
    let buyer = sdk.buyer();
    let mut streams = crate::OfferByStream::new();
    let mut counter = 0u8;
    for (status, codes, failed) in [
        (5, &[200, 400, 502][..], true),
        (
            4,
            &[
                401, 402, 404, 405, 408, 410, 421, 423, 424, 426, 498, 500, 502, 503, 504,
            ],
            true,
        ),
        (4, &[400, 403, 413, 422, 429, 451, 499, 409, 418], false),
        (1, &[500], false),
        (3, &[500], false),
        (6, &[500], false),
    ] {
        for &code in codes {
            counter += 1;
            let address = [counter; 64];
            let id = offer(counter, 1, NOW).id();
            streams.insert(address, id);
            for n in 1..=10 {
                let (status, code) = if n == 10 { (status, code) } else { (1, 200) };
                chain.push(
                    book(),
                    "tee.request.closed",
                    json!({"stream":hex::encode(address),"n":n,"status":status,"code":code}),
                );
            }
            let view = buyer.read().await;
            let (scores, _) = buyer.history(&view, book(), &streams);
            assert_eq!(scores[&id].len(), 10);
            assert_eq!(
                scores[&id].iter().filter(|&&bad| bad).count(),
                usize::from(failed),
                "{status} {code}"
            );
        }
    }
}

#[tokio::test]
async fn widening_the_rank_window_includes_the_success_just_beyond_the_old_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, a, _) = chain();
    let sdk = client(&chain, dir.path()).await;
    let buyer = sdk.buyer();
    let mut params = chain.events.lock().unwrap()[1].data.clone();
    let connections = crate::OfferByStream::from([(STREAM, a.id())]);
    for (n, age, status, code) in [(1, 1801, 1, 200), (2, 1799, 5, 502)] {
        chain.push(
            book(),
            "tee.request.closed",
            json!({"stream":hex::encode(STREAM),"n":n,"status":status,"code":code}),
        );
        chain.events.lock().unwrap().last_mut().unwrap().block_time = NOW - age;
    }
    for (window, expected) in [(1800, vec![true]), (2000, vec![false, true])] {
        if window == 2000 {
            params["tuning"]["rank_window_s"] = json!(window);
            chain.push(PARAMS, "tee.params.tuning", params.clone());
        }
        let view = buyer.read().await;
        assert_eq!(buyer.since(&view), NOW - window);
        let (results, _) = buyer.history(&view, book(), &connections);
        assert_eq!(results[&a.id()], expected);
    }
}

/// G3, C1: speech is sold by the characters of its input, so these choose the price step: the
/// buyer expects the price that the contracts take, and they take nothing for a wrong step.
#[test]
fn c1_the_buyer_expects_the_step_of_the_input_that_the_contracts_bill() {
    use tee_market_api::{InvoiceRow, LineCount};
    let pair: tee_miner_provider_api::seller_config::PairRates =
        serde_json::from_value(json!({"lines":[
                {"kind":"characters","up_to":10,"price":20_000_000_000u64},
                {"kind":"characters","price":15_000_000_000u64}],
            "text":{"op":["/audio/speech"]}}))
        .unwrap();
    let sale = pair.sale(u32::MAX, None).unwrap();
    let mut offer = offer(1, 1, NOW);
    offer.text = sale.text_bytes();
    offer.rates = sale.rates;
    for (input, line, price) in [("Hello", 0, 100_000), ("Hello world", 1, 165_000)] {
        let operation = crate::Operation {
            path: "/audio/speech".into(),
            content_type: "application/json".into(),
            body: json!({"model":"canonical","input":input})
                .to_string()
                .into(),
        };
        assert_eq!(offer.ordered(&Value::Null, Some(&operation)), Some(price));
        let billed = |line| {
            let count = input.len() as u32;
            let row = InvoiceRow {
                n: 1,
                first_token_ms: 1,
                generation_ms: 1,
                status: 1,
                code: 200,
                usage: vec![LineCount { line, count }],
            };
            row.due(&offer.rates)
        };
        assert_eq!((billed(line), billed(1 - line)), (Some(price), None));
    }
}
