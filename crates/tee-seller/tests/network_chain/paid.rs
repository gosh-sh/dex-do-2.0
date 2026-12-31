//! P12 and P19. The node serves deterministic finalized facts over the
//! network reader. The settlement fixture supplies a funded S2/S3 stream.
use super::support::*;
use super::{address_field, field, link, part, row, Chain, Fake};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tee_market_api::{Decode, Encode, InvoiceList};
use tee_seller::{Action, BuyerRequest, Event, Fees, Identities, Seller, WalletCall};

fn start(state: Option<&Value>) -> Seller {
    let mut s = Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(MODEL, BOOK)]),
            releases: RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: RENT_PER_DAY,
            payout: 3,
            invoice_report: 0,
            work: 0,
            deploy: DEPLOY_FEE,
        },
    )
    .unwrap();
    let (wasm, data) = selected(0, false);
    assert!(s.verifier_executable(&wasm));
    event(&mut s, VERIFIER, "avm.account.init", data);
    if let Some(snapshot) = state {
        s.restore_state(snapshot).unwrap();
    }
    seed_uncounted(&mut s);
    withdrawn(&mut s, BOOK);
    let amount = 100000u64;
    event(&mut s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(STREAM)),
    );
    event(
        &mut s,
        STREAM,
        "tee.stream.funded",
        json!({"amount":amount}),
    );
    s.stream_balance(STREAM, Some(keep() + u128::from(amount)));
    event(&mut s, STREAM, "tee.stream.handover", handover());
    signed(&mut s);
    s
}

fn event(s: &mut Seller, source: [u8; 64], name: &str, data: Value) {
    s.observe(Event {
        chain_order: String::new(),
        id: event_id(),
        source,
        name: name.into(),
        data,
        block_time: NOW + if name == "tee.call.failed" { 62 } else { 0 },
    })
    .unwrap();
}
fn event_id() -> Vec<u8> {
    static ID: AtomicU64 = AtomicU64::new(1);
    ID.fetch_add(1, Ordering::Relaxed).to_be_bytes().to_vec()
}
fn clock(s: &mut Seller, now: u64) {
    s.check_clock(now * 1000, now * 1000).unwrap();
}
fn seed_uncounted(s: &mut Seller) {
    // P13: chain reads set the guest clock.
    clock(s, NOW - 1);
    clock(s, NOW);
    event(
        s,
        PARAMETERS,
        "tee.params.tuning",
        json!({"tuning":tuning()}),
    );
    event(
        s,
        PARAMETERS,
        "tee.params.market",
        json!({"market":market()}),
    );
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    let mut profile = status(256, 4, true);
    profile["sealed"] = json!(true);
    s.update_status(profile).unwrap();
    event(
        s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW, NOW + 86400),
    );
    event(
        s,
        BOOK,
        "tee.book.created",
        json!({"model_hash":hex::encode(sha2::Sha256::digest(MODEL.as_bytes())),"flags":0,"model_name":MODEL}),
    );
}

fn request(n: u64) -> BuyerRequest {
    BuyerRequest {
        deal: hex::encode(STREAM),
        n: n.to_string(),
        sig: signature(STREAM),
        body: br#"{ "model":"canonical", "messages":[], "stream":true }"#.to_vec(),
    }
}
fn signed(s: &mut Seller) -> Vec<WalletCall> {
    let actions = s.tick();
    for action in actions {
        if let Action::SignOffer { model, .. } = action {
            s.signed_offer(
                &model,
                json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
            )
            .unwrap();
        }
    }
    wallets(s.tick())
}

fn complete(s: &mut Seller, n: u64, status: u8) {
    let admitted = s.admit(request(n)).unwrap();
    s.finish(&admitted, Some(certificate(STREAM, n, status)), true)
        .unwrap();
}

fn due(s: &Seller) -> Vec<Vec<u64>> {
    s.due_invoices(false)
        .iter()
        .map(|g| g.iter().map(|c| c.body["n"].as_u64().unwrap()).collect())
        .collect()
}

fn advance(s: &mut Seller, ms: u64) {
    s.apply_read(NOW * 1000 + ms, NOW * 1000 + ms, vec![])
        .unwrap();
}

fn send(s: &mut Seller, nonce: u64) -> WalletCall {
    use ed25519_dalek::Signer;
    use tee_market_api::{invoice_digest, Address};
    let group = s.due_invoices(false).remove(0);
    let draft = tee_seller::invoice_attempt(&group, [0; 64]).unwrap();
    let list = decode(&draft);
    let digest = invoice_digest(
        &Address(STREAM),
        &Sha256::digest(MODEL.as_bytes()).into(),
        &list,
    );
    let sig = ed25519_dalek::SigningKey::from_bytes(&MINER_SEED).sign(&digest);
    let call = tee_seller::invoice_attempt(&group, sig.to_bytes()).unwrap();
    let actual = ed25519_dalek::Signature::from_slice(
        &hex::decode(call.body["sig"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let actual_digest = invoice_digest(
        &Address(STREAM),
        &Sha256::digest(MODEL.as_bytes()).into(),
        &decode(&call),
    );
    ed25519_dalek::VerifyingKey::from_bytes(&miner_key())
        .unwrap()
        .verify_strict(&actual_digest, &actual)
        .unwrap();
    assert!(s.call_allowed(&call));
    s.flight_sent(&call, nonce);
    call
}
fn decode(call: &WalletCall) -> InvoiceList {
    assert_eq!((call.to, call.method.as_str()), (STREAM, "invoice"));
    InvoiceList::from_bytes(&hex::decode(call.body["list"].as_str().unwrap()).unwrap()).unwrap()
}

const FIRST: u64 = (NOW + 60) * 1000;

/// S2, S3, S4. Model finalized Book messages with the actual ordered
/// list and rates. A duplicate number rejects the whole list.
#[derive(Default)]
struct Book {
    entries: BTreeMap<u64, u128>,
    messages: Vec<Value>,
}
impl Book {
    fn accept(&mut self, call: &WalletCall) -> bool {
        let list = decode(call);
        if list.rows.iter().any(|r| self.entries.contains_key(&r.n)) {
            return false;
        }
        let mut report = report(STREAM, 1, 1, 20);
        let mut amount = 0;
        for r in &list.rows {
            let paid = r.due(&report.rates).unwrap();
            assert_eq!(self.entries.insert(r.n, paid), None);
            amount += paid;
        }
        report.report_hash = Sha256::digest(list.to_bytes()).into();
        report.amount = amount;
        report.list = list;
        let commission = report
            .list
            .rows
            .iter()
            .map(|r| {
                let paid = self.entries[&r.n];
                (paid * u128::from(report.commission_bp)).div_ceil(10_000)
            })
            .sum::<u128>();
        self.messages.push(json!({"amount":amount,"commission":commission,"rows":rows(&report.list),"hash":hex::encode(report.report_hash),"count":report.list.rows.len()}));
        true
    }
    async fn read(&self, s: &mut Seller, sec: u64) {
        let node = link(Fake::default(), |_| {}).await;
        node.chain.follow_book(BOOK);
        for (i, m) in self.messages.iter().enumerate() {
            let fields = json!([
                address_field("stream", &STREAM),
                address_field("seller_wallet", &SELLER_WALLET),
                field("count", "u64", json!(m["count"].to_string())),
                field("amount", "u128", json!(m["amount"].to_string())),
                field("commission", "u128", json!(m["commission"].to_string())),
                field("report_hash", "data", m["hash"].clone())
            ]);
            let item = row(
                &format!("{:04}", i + 1),
                BOOK,
                "tee.request.closed",
                "b1",
                NOW + sec,
                fields,
            );
            let rows = json!([
                field("part", "u64", json!("1")),
                field("parts", "u64", json!("1")),
                field("rows", "data", m["rows"].clone()),
            ]);
            let rows = part(&item, 1, "tee.request.rows", rows);
            let mut fake = node.fake.lock().unwrap();
            fake.rows.extend([item, rows]);
        }
        let events = node.chain.next_events().await.unwrap().events;
        let reports: Vec<_> = events
            .into_iter()
            .filter(|e| e.name == "tee.request.closed")
            .collect();
        assert_eq!(reports.len(), self.messages.len());
        for (e, m) in reports.iter().zip(&self.messages) {
            assert_eq!(e.data["rows"], m["rows"]);
            assert_eq!(
                e.data["amount"].as_str().unwrap().parse::<u64>().unwrap(),
                m["amount"]
            );
        }
        advance(s, sec * 1000);
        for e in reports {
            s.observe(e).unwrap();
        }
    }
}

#[tokio::test]
async fn restart_cuts() {
    for cut in 0..4 {
        let mut s = start(None);
        complete(&mut s, 7, 1);
        advance(&mut s, 30_000);
        complete(&mut s, 5, 6);
        advance(&mut s, 59_999);
        assert!(due(&s).is_empty(), "paid.early");
        let mut book = Book::default();
        let mut pending = None;
        if cut > 0 {
            advance(&mut s, 60_000);
            assert_eq!(due(&s), [vec![7, 5]], "paid.tick");
            let call = send(&mut s, FIRST);
            if cut == 3 {
                assert!(book.accept(&call));
            }
            pending = Some(call);
        }
        let disk = s.take_state().unwrap();
        assert_eq!(disk["unsent"].as_array().unwrap().len(), 2, "paid.seal");
        drop(s);
        let mut s = start(Some(&disk));
        advance(&mut s, 61_000);
        let call = match pending {
            None => {
                assert_eq!(due(&s), [vec![7, 5]], "paid.restart");
                send(&mut s, FIRST + 1000)
            }
            Some(original) => {
                assert!(due(&s).is_empty(), "paid.pending");
                let restored = wallets(s.tick())
                    .into_iter()
                    .filter(|c| c.method == "invoice")
                    .collect::<Vec<_>>();
                assert!(restored.is_empty(), "paid.quiet");
                let kept = s.take_state().unwrap_or_else(|| disk.clone());
                assert_eq!(kept["unsent"], disk["unsent"], "paid.identity");
                assert_eq!(disk["unsent"][0]["nonce"], FIRST, "paid.nonce");
                assert_eq!(disk["unsent"][0]["signed"], original.body["sig"]);
                if cut == 1 {
                    // No ingress before the crash. A later send leaves the missing call open until finalized expiry.
                    let node = sent_node(FIRST + 1, STREAM).await;
                    assert_eq!(
                        node.chain
                            .executed(&super::wallet(), (FIRST, &STREAM), NOW)
                            .await,
                        Ok(None)
                    );
                    node.fake.lock().unwrap().state_s = tee_seller::expire_at(FIRST) + 1;
                    node.fake.lock().unwrap().accounts.insert(
                        super::account(&super::wallet()),
                        super::account_payload(super::wallet(), &super::wallet_state(FIRST + 1)),
                    );
                    assert_eq!(
                        node.chain.never_ran(&super::wallet(), FIRST, &STREAM).await,
                        Ok(true)
                    );
                    // The companion unit test covers the retry under the full program view.
                    assert_eq!(
                        decode(&original)
                            .rows
                            .iter()
                            .map(|r| r.n)
                            .collect::<Vec<_>>(),
                        [7, 5]
                    );
                } else {
                    let node = sent_node(FIRST, STREAM).await;
                    assert_eq!(
                        node.chain
                            .executed(&super::wallet(), (FIRST, &STREAM), NOW)
                            .await,
                        Ok(Some(true))
                    );
                }
                assert!(original.body["sig"].is_string());
                original
            }
        };
        if cut < 3 {
            assert!(book.accept(&call));
        }
        book.read(&mut s, 63).await;
        advance(&mut s, 122_000);
        assert!(due(&s).is_empty());
        assert!(!book.accept(&call));
        assert!(
            s.take_state()
                .is_some_and(|v| v["unsent"].as_array().is_none_or(Vec::is_empty)),
            "paid.commit"
        );
        assert_eq!(book.entries, BTreeMap::from([(5, 20), (7, 20)]));
        assert_eq!(book.messages.len(), 1);
        assert_eq!(
            (
                book.messages[0]["amount"].as_u64(),
                book.messages[0]["commission"].as_u64()
            ),
            (Some(40), Some(2)),
            "paid.cash"
        );
    }
}

#[tokio::test]
async fn refusal_race() {
    let mut s = start(None);
    for n in [8, 2, 4] {
        complete(&mut s, n, 3);
    }
    complete(&mut s, 5, 1);
    advance(&mut s, 60_000);
    assert_eq!(due(&s), [vec![5], vec![8, 2, 4]]);
    let mut book = Book::default();
    let answer = send(&mut s, FIRST);
    assert!(book.accept(&answer));
    let refusals = send(&mut s, FIRST + 1);
    // S4 fixture injects just the finalized refusal number.
    let mut buyer = refusals.clone();
    let mut single = decode(&buyer);
    single.rows.retain(|row| row.n == 2);
    buyer.body["list"] = json!(hex::encode(single.to_bytes()));
    assert!(book.accept(&buyer));
    assert!(!book.accept(&refusals));
    assert_eq!(book.entries, BTreeMap::from([(2, 0), (5, 20)]));
    book.read(&mut s, 61).await;
    assert!(due(&s).is_empty());
    event(
        &mut s,
        SELLER_WALLET,
        "tee.call.failed",
        json!({"to":hex::encode(STREAM),"nonce":FIRST+1,"status":1006}),
    );
    assert_eq!(due(&s), [vec![8, 4]], "paid.remainder");
    let retry = send(&mut s, FIRST + 2000);
    assert!(book.accept(&retry));
    book.read(&mut s, 63).await;
    assert!(due(&s).is_empty());
    assert_eq!(
        book.entries,
        BTreeMap::from([(2, 0), (4, 0), (5, 20), (8, 0)])
    );
}
fn wallets(actions: Vec<Action>) -> Vec<WalletCall> {
    actions
        .into_iter()
        .filter_map(|action| {
            if let Action::Wallet(call) = action {
                Some(call)
            } else {
                None
            }
        })
        .collect()
}

async fn sent_node(slot: u64, to: [u8; 64]) -> super::Link {
    use super::{account, dapp, wallet};
    let sent_to = |order: &str, time: u64, nonce: u64, to: [u8; 64]| {
        let to = format!("{}:{}", dapp(&to), account(&to));
        let fields = json!([
            field("nonce", "u64", json!(nonce.to_string())),
            field("to", "address", json!(to)),
            field("value", "u128", json!("0")),
        ]);
        row(order, wallet(), "tee.wallet.sent", "b1", time, fields)
    };
    link(
        Fake {
            rows: vec![sent_to("01", slot / 1000, slot, to)],
            ..Fake::default()
        },
        |_| {},
    )
    .await
}

/// P10, P12, P13. The minute is measured at completion, not at
/// the latest visible block. Reconnect without rolling the clock back.
#[tokio::test]
async fn stale_source() {
    for delay in [59_000, 61_000] {
        let mut s = start(None);
        let source = link(
            Fake {
                newest: NOW,
                ..Fake::default()
            },
            |_| {},
        )
        .await;
        complete(&mut s, 1, 1);
        let mut book = Book::default();
        for (elapsed, head) in [(delay, NOW + 1), (delay + 1_000, NOW + 2)] {
            source.fake.lock().unwrap().newest = head;
            let update = source.chain.next_events().await.unwrap();
            assert_eq!(update.block_time_ms, head * 1000);
            s.set_monotonic_ms(elapsed);
            s.check_clock(NOW * 1000 + elapsed, update.block_time_ms)
                .unwrap();
            assert_eq!(
                due(&s),
                if elapsed < 60_000 {
                    Vec::<Vec<u64>>::new()
                } else {
                    vec![vec![1]]
                },
                "paid.minute"
            );
        }
        let call = send(&mut s, FIRST + delay - 59_000);
        source.fake.lock().unwrap().fail = true;
        assert!(source.chain.next_events().await.is_err());
        let disk = s.take_state().unwrap();
        drop(s);
        let mut s = start(Some(&disk));
        advance(&mut s, 63_000);
        assert!(due(&s).is_empty());
        assert!(book.accept(&call));
        book.read(&mut s, 64).await;
        assert_eq!(book.entries, BTreeMap::from([(1, 20)]));
        assert!(s.due_invoices(true).is_empty());
    }
}

#[tokio::test]
async fn advancing_old_head() {
    // P10 on this revision includes wall age. Even an advancing page must not authorize work
    // later than the seller's longest silence (S5) less the 300 s of a message.
    let mut s = start(None);
    s.observe(Event {
        chain_order: String::new(),
        id: event_id(),
        source: STREAM,
        name: "tee.stream.handover".into(),
        data: handover(),
        block_time: NOW + 1,
    })
    .unwrap();
    let node = link(
        Fake {
            newest: NOW + 1,
            ..Fake::default()
        },
        |_| {},
    )
    .await;
    for (delta, age) in [(1, 900_000), (2, 900_001)] {
        node.fake.lock().unwrap().newest = NOW + delta;
        let update = node.chain.next_events().await.unwrap();
        s.set_monotonic_ms(delta * 1000);
        s.check_clock((NOW + delta) * 1000 + age, update.block_time_ms)
            .unwrap();
        if delta == 1 {
            complete(&mut s, 10, 1);
        } else {
            assert_eq!(
                s.admit(request(11)).err().map(|e| e.status),
                Some(503),
                "paid.lag"
            );
        }
    }
    node.fake.lock().unwrap().newest = NOW + 961;
    let update = node.chain.next_events().await.unwrap();
    s.check_clock((NOW + 961) * 1000, update.block_time_ms)
        .unwrap();
    let mut book = Book::default();
    let call = send(&mut s, (NOW + 961) * 1000);
    assert!(book.accept(&call));
    book.read(&mut s, 962).await;
    assert_eq!(book.entries, BTreeMap::from([(10, 20)]));
    assert!(due(&s).is_empty());
}

/// P19. An empty page is inconclusive. The boundary of the finalized
/// Wallet account and an execution of this exact send give different facts.
#[tokio::test]
async fn expiry_and_replay() {
    use super::{account, account_payload, wallet, wallet_key, GOSH, PACKAGES};
    let state = |nonce: u64| {
        let state = tee_market_api::WalletState {
            shared: tee_market_api::k1::shared_from_init(&GOSH, PACKAGES.as_ref()).unwrap(),
            key: wallet_key(),
            nonce,
            registration: None,
            machine: None,
            proven_hw: None,
            module: None,
            boosts_at: 0,
            boosts_portions: [0; 3],
            boosts_epoch: 0,
            boosts_offers: 0,
            boosts_deals: 0,
            boosts_counts_due: false,
            boosts_purchase_receipts: 0,
            pending_deployment: None,
            paid_deployment: None,
            migrate_boosts: false,
        };
        let state = tee_market_api::Encode::to_bytes(&state);
        Some([&[tee_market_api::ROLE_WALLET], &state[..]].concat())
    };

    let mut s = start(None);
    complete(&mut s, 9, 1);
    advance(&mut s, 60_000);
    let original = send(&mut s, FIRST);
    let disk = s.take_state().unwrap();
    let mut s = start(Some(&disk));
    let mut book = Book::default();
    let silence = link(Fake::default(), |_| {}).await;
    assert_eq!(
        silence.chain.never_ran(&wallet(), FIRST, &STREAM).await,
        Ok(false),
        "paid.silence"
    );
    assert_eq!(
        silence
            .chain
            .executed(&wallet(), (FIRST, &STREAM), NOW)
            .await,
        Ok(None)
    );
    advance(&mut s, 360_000);
    assert!(due(&s).is_empty());
    let observed = 1_700_000_000;
    let end = (observed - 300) * 1000;
    for (nonce, latest, expected) in [
        (end, end - 1, false),
        (end - 1000, end - 1001, true),
        (end - 1000, end - 1000, true),
    ] {
        let boc = state(latest).unwrap();
        let node = link(
            Fake {
                accounts: BTreeMap::from([(account(&wallet()), account_payload(wallet(), &boc))]),
                ..Fake::default()
            },
            |_| {},
        )
        .await;
        assert_eq!(
            node.chain.never_ran(&wallet(), nonce, &STREAM).await,
            Ok(expected),
            "paid.expiry"
        );
    }
    let later = sent_node(FIRST + 1, STREAM).await;
    assert_eq!(
        later.chain.never_ran(&wallet(), FIRST, &STREAM).await,
        Ok(false)
    );
    let fresh = tee_seller::wallet_nonce(FIRST + 1, FIRST).unwrap();
    assert_eq!(fresh, FIRST + 2, "paid.nonce_order");
    let replay = sent_node(FIRST, STREAM).await;
    assert_eq!(
        replay.chain.never_ran(&wallet(), FIRST, &STREAM).await,
        Ok(false)
    );
    assert!(book.accept(&original));
    assert!(!book.accept(&original));
    book.read(&mut s, 361).await;
    assert_eq!(book.entries, BTreeMap::from([(9, 20)]));
    assert_eq!(book.messages.len(), 1, "paid.list_count");
    assert!(s.due_invoices(true).is_empty());
}

/// S1, S2, S5 and P10. Pending rows constrain the next request even
/// while the most recent report is behind the Stream's finalized bitmap. The time since the close
/// refuses no invoice; only the end of the deal does.
#[tokio::test]
async fn closing_window() {
    for delivery in [1200, 1201, 40_000] {
        let mut s = start(None);
        complete(&mut s, 1, 1);
        advance(&mut s, 1_000);
        complete(&mut s, 1024, 1);
        advance(&mut s, 2_000);
        assert_eq!(
            s.admit(request(1025)).err().map(|e| e.status),
            Some(410),
            "paid.window"
        );
        let late = s.admit(request(2)).unwrap();
        advance(&mut s, 3_000);
        event(
            &mut s,
            STREAM,
            "tee.stream.closing",
            json!({"requested_at":NOW+3}),
        );
        assert_eq!(
            s.admit(request(3)).err().map(|e| e.status),
            Some(410),
            "paid.close"
        );
        assert_eq!(due(&s), [vec![1, 1024]], "paid.flush");
        let mut book = Book::default();
        let initial = send(&mut s, (NOW + 3) * 1000);
        assert!(book.accept(&initial));
        book.read(&mut s, 4).await;
        advance(&mut s, 600_000);
        s.finish(&late, Some(certificate(STREAM, 2, 1)), true)
            .unwrap();
        assert_eq!(due(&s), [vec![2]], "paid.last");
        let last = send(&mut s, (NOW + 600) * 1000);
        advance(&mut s, (3 + delivery) * 1000);
        assert!(s.call_allowed(&last), "paid.close_time");
        assert!(book.accept(&last));
        book.read(&mut s, 3 + delivery).await;
        assert_eq!(book.entries.values().sum::<u128>(), 60);
        assert!(book.entries.contains_key(&2));
        event(
            &mut s,
            BOOK,
            "tee.stream.ended",
            json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET),"handover":true}),
        );
        assert!(!s.call_allowed(&last));
        assert!(s.due_invoices(true).is_empty());
    }
}
