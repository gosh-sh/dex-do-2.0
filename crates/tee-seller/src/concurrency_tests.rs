//! P18: requests of different deals never wait for each other, a check holds
//! no lock, and every count stays exact under any interleaving of many
//! threads. All events are explicit local test doubles, never market
//! contracts.
use super::{support::*, *};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    cell::RefCell,
    sync::{atomic::AtomicUsize, mpsc},
    thread,
    time::{Duration, Instant},
};

const MODELS: [&str; 4] = [MODEL, "second", "third", LONGEST];
/// K1: a name that fills the field of the Book.
const LONGEST: &str = match std::str::from_utf8(&[b'm'; 128]) {
    Ok(name) => name,
    Err(_) => panic!(),
};
const BOOKS: [[u8; 64]; 4] = [BOOK, [0x28; 64], [0x29; 64], [0x2a; 64]];
/// G8 with L = 100 and prices (1, 0.25, 2) SHELL: reserve 200, commission 1,
/// a report route and a payout route.
const COST: u128 = 200 + 1 + REPORT + PAYOUT;
const REPORT: u128 = 2;
const PAYOUT: u128 = 3;
/// Requests a deal's free money covers at the start of each round.
const COVERED: u128 = 4;
const TARGET: u128 = COVERED * COST + COST - 1;
const DEALS: usize = 64;
const WORKERS: usize = 4;
const ROUNDS: u64 = 12;
const WAIT: Duration = Duration::from_secs(20);

thread_local! {
    static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}
/// The test's stop in `Shared::admit` and `Shared::finish` where they hold
/// no lock: it runs once on the thread that set it.
pub(super) fn unlocked() {
    let hook = HOOK.with(|hook| hook.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// P13: a guest clock that reads `guest_ms`.
fn at(guest_ms: u64) -> MemoryClock {
    MemoryClock(AtomicU64::new(guest_ms), AtomicU64::new(0))
}
fn stream(i: usize) -> [u8; 64] {
    stream_address(book_of(i), 0x80 + i as u8)
}
fn buyer_key(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[0x40 + i as u8; 32])
}
fn model_of(i: usize) -> &'static str {
    MODELS[i % 4]
}
fn profile_of(i: usize) -> &'static str {
    if i % 4 < 2 {
        PROVIDER
    } else {
        SECOND_PROVIDER
    }
}
fn book_of(i: usize) -> [u8; 64] {
    BOOKS[i % 4]
}
fn event(source: [u8; 64], name: &str, data: Value) -> Event {
    static ID: AtomicU64 = AtomicU64::new(1);
    Event {
        chain_order: String::new(),
        id: ID.fetch_add(1, SeqCst).to_be_bytes().to_vec(),
        source,
        name: name.into(),
        data,
        block_time: NOW,
    }
}
/// The miner's status with `miner` free slots and `profile` free slots in
/// each of the two profiles.
fn slots(miner: u64, profile: u64) -> Value {
    let entry = |models: &[&str]| {
        let probe: Map<String, Value> = models
            .iter()
            .map(|m| {
                (
                    m.to_string(),
                    json!({"ok":true,"request_id":hex::encode([7;16])}),
                )
            })
            .collect();
        let lengths: Map<String, Value> = models
            .iter()
            .map(|m| (m.to_string(), json!(4096)))
            .collect();
        json!({"plugin":"bench","models":models,"ready":true,"context_lengths":lengths,
            "slots":{"max":profile,"busy":0,"free":profile},"probe":probe})
    };
    let mut status = status(1, 1, true);
    status["slots"] = json!({"max":miner,"busy":0,"free":miner});
    status["profiles"] = json!({PROVIDER:entry(&MODELS[..2]),SECOND_PROVIDER:entry(&MODELS[2..])});
    status
}
/// A seller with four books in two profiles and `deals` deals, each with
/// `TARGET` free money and its handover; it returns each deal's events.
fn seller(deals: usize) -> (Arc<Shared>, Vec<Vec<Event>>) {
    let mut s = Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: support::books(&[
                (MODELS[0], BOOKS[0]),
                (MODELS[1], BOOKS[1]),
                (MODELS[2], BOOKS[2]),
                (MODELS[3], BOOKS[3]),
            ]),
            releases: RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: RENT_PER_DAY,
            payout: PAYOUT,
            invoice_report: REPORT,
            work: 0,
            deploy: DEPLOY_FEE,
        },
    )
    .unwrap();
    // P13: chain reads set the guest clock.
    s.check_clock((NOW - 1) * 1000, (NOW - 1) * 1000).unwrap();
    s.check_clock(NOW * 1000, NOW * 1000).unwrap();
    // P7: the accepted `config` selects the models whose books the view follows.
    let mut config = config();
    for (i, model) in MODELS.into_iter().enumerate() {
        config["models"][model][profile_of(i)] = config["models"][MODEL][PROVIDER].clone();
    }
    s.configure(&serde_json::to_vec(&config).unwrap()).unwrap();
    let mut setup = vec![
        event(PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()})),
        event(PARAMETERS, "tee.params.market", json!({"market":market()})),
        event(
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW, NOW + 86400),
        ),
    ];
    for (m, model) in MODELS.iter().enumerate() {
        let hash = hex::encode(Sha256::digest(model.as_bytes()));
        setup.push(event(
            BOOKS[m],
            "tee.book.created",
            json!({"model_hash":hash,"flags":0,"model_name":model}),
        ));
    }
    for e in setup {
        s.observe(e).unwrap();
    }
    s.update_status(slots(10_000, 5_000)).unwrap();
    for (i, model) in MODELS.into_iter().enumerate() {
        lock(&s.0.book_offers(model).unwrap())
            .get_mut(profile_of(i))
            .unwrap()
            .funds = Some(50 * DEAL_NETWORK_FEE);
        set_backing(&s.0, model, profile_of(i), DEAL_NETWORK_FEE);
    }
    let reads = (0..deals)
        .map(|i| {
            let mut fields = deal_fields(stream(i));
            fields["provider"] = json!(profile_of(i));
            fields["buyer_pubkey"] = json!(hex::encode(buyer_key(i).verifying_key().to_bytes()));
            let events = vec![
                event(book_of(i), "tee.stream.deployed", pack(&fields)),
                event(book_of(i), "tee.stream.rates", rates(&fields)),
                event(
                    stream(i),
                    "tee.stream.funded",
                    json!({"amount":(TARGET).to_string()}),
                ),
                event(stream(i), "tee.stream.handover", handover()),
            ];
            for e in &events {
                s.observe(e.clone()).unwrap();
            }
            // X1: the stream's native balance after these events.
            s.stream_balance(stream(i), Some(keep() + TARGET));
            events
        })
        .collect();
    (Arc::new(s.0), reads)
}
fn request(i: usize, n: u64, model: &str) -> BuyerRequest {
    let mut preimage = b"tee-market/v1/request\0".to_vec();
    preimage.extend_from_slice(&stream(i));
    BuyerRequest {
        deal: hex::encode(stream(i)),
        n: n.to_string(),
        sig: hex::encode(buyer_key(i).sign(&Sha256::digest(preimage)).to_bytes()),
        body: serde_json::to_vec(&json!({"model":model,"messages":[],"stream":true})).unwrap(),
    }
}
/// The miner's TMU5 certificate of request `n` of deal `i` for its model.
fn certificate_of(i: usize, n: u64, status: u8) -> Value {
    let cert = certificate(stream(i), n, status);
    let mut preimage = hex::decode(cert["preimage"].as_str().unwrap()).unwrap();
    preimage[68..100].copy_from_slice(&Sha256::digest(model_of(i).as_bytes()));
    let sig = SigningKey::from_bytes(&MINER_SEED).sign(&Sha256::digest(&preimage));
    json!({"preimage":hex::encode(preimage),"sig":hex::encode(sig.to_bytes())})
}
/// Request `n` ends with an invoice (status 1), a refusal (status 3) or no
/// certificate (0).
fn completion(n: u64) -> u8 {
    [1, 3, 0][(n % 3) as usize]
}
/// The amount an invoice of request `n` pays; its commission is 1 (G8).
fn paid(n: u64) -> u64 {
    150 + n % 50
}

/// K1: the buyer sends the provider's whole name, and the deal has the first 128 bytes of it.
#[test]
fn k1_a_request_with_a_longer_model_name_is_served_by_the_deal_of_its_market_name() {
    let (s, _) = seller(4);
    let admitted = s
        .admit(request(3, 1, &format!("{LONGEST}-2026")), NOW, 0)
        .unwrap();
    assert_eq!(admitted.model, LONGEST);
    let other = s.admit(request(2, 1, &format!("{LONGEST}-2026")), NOW, 0);
    assert_eq!(other.unwrap_err().code, "unknown_deal");
}

#[test]
fn p18_a_request_is_admitted_while_another_deal_and_the_shared_state_are_locked() {
    let (s, _) = seller(2);
    // A chain read sets the guest clock; the request comes 100 ms later.
    s.check_clock(NOW * 1000 + 1, &at(NOW * 1000)).unwrap();
    let other = s.deal(&stream(1)).unwrap();
    // Deal 1's lock as its admission or completion holds it, and every lock
    // of the event view, the chain reads, the offers and the action queue.
    let offers = s.all_offers();
    let held = (
        other.state(),
        s.program(),
        offers.iter().map(|(_, o)| lock(o)).collect::<Vec<_>>(),
        s.seen(),
        s.queued(),
    );
    let (sender, admitted) = mpsc::channel();
    let shared = s.clone();
    thread::spawn(move || {
        let guest = NOW * 1000 + 100;
        let result = shared.admit(request(0, 1, model_of(0)), guest / 1000, 0);
        let _ = sender.send(result.map(|a| a.n).map_err(|e| (e.status, e.code)));
    });
    assert_eq!(
        admitted
            .recv_timeout(WAIT)
            .expect("deal 0 waited for a lock it does not use"),
        Ok(1)
    );
    // A request of deal 1 waits for its own deal's counters, and only for them.
    let (sender, admitted) = mpsc::channel();
    let shared = s.clone();
    thread::spawn(move || {
        let result = shared.admit(request(1, 1, model_of(1)), NOW, 0);
        let _ = sender.send(result.map(|a| a.n).map_err(|e| (e.status, e.code)));
    });
    assert!(admitted.recv_timeout(Duration::from_millis(200)).is_err());
    drop(held);
    assert_eq!(admitted.recv_timeout(WAIT).unwrap(), Ok(1));
}

#[test]
fn p18_a_slow_signature_or_certificate_check_of_one_deal_delays_no_other_request() {
    let (s, _) = seller(2);
    let first = s.admit(request(1, 1, model_of(1)), NOW, 0).unwrap();
    // While deal 1 waits in its check: a request of deal 0 and, during its
    // signature check, another request of deal 1 itself.
    for (step, n, others) in [
        ("certificate check", 1u64, vec![(0, 1)]),
        ("signature check", 2, vec![(0, 2), (1, 3)]),
    ] {
        let (paused, stopped) = mpsc::channel();
        let (resume, resumed) = mpsc::channel::<()>();
        let shared = s.clone();
        let admission = first.clone();
        // Deal 1 stops inside its check, where it holds no lock.
        let slow = thread::spawn(move || {
            HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    paused.send(()).unwrap();
                    let _ = resumed.recv_timeout(WAIT);
                }));
            });
            if n == 1 {
                shared
                    .finish(&admission, Some(certificate_of(1, 1, 1)), true, None)
                    .map(|calls| calls.len() as u64)
            } else {
                shared
                    .admit(request(1, 2, model_of(1)), NOW, 0)
                    .map(|a| a.n)
            }
        });
        stopped
            .recv_timeout(WAIT)
            .expect("deal 1 reaches its check");
        for (i, m) in others {
            let (sender, admitted) = mpsc::channel();
            let shared = s.clone();
            thread::spawn(move || {
                let result = shared.admit(request(i, m, model_of(i)), NOW, 0);
                let _ = sender.send(result.map(|a| a.n).map_err(|e| (e.status, e.code)));
            });
            assert_eq!(
                admitted
                    .recv_timeout(WAIT)
                    .unwrap_or_else(|_| panic!("deal {i} waited for deal 1's {step}")),
                Ok(m)
            );
        }
        resume.send(()).unwrap();
        // Deal 1's invoice, then its second request.
        assert_eq!(slow.join().unwrap().map_err(|e| (e.status, e.code)), Ok(n));
    }
}

/// A deal as the test counts it: its funds, fundings, money spent and
/// request numbers.
#[derive(Default)]
struct Kept {
    funded: u128,
    fundings: u64,
    spent: u128,
    closed: BTreeSet<u64>,
    used: BTreeSet<u64>,
}

/// Worker `w` of one race: job `j` of deal `d` is its own when
/// `(d + j) % WORKERS == w`, and every worker goes through the deals in
/// its own order.
fn race(
    s: &Shared,
    deals: &[usize],
    base: u64,
    w: usize,
    operations: &AtomicUsize,
) -> Vec<(usize, Admission)> {
    let mut admitted = Vec::new();
    for k in 0..deals.len() {
        let d = deals[(k + w * 5) % deals.len()];
        let own = model_of(d);
        // `COVERED + 1` numbers, the first one twice, and one request in
        // another model's book.
        let jobs = (1..=COVERED as u64 + 1)
            .map(|n| (base + n, own))
            .chain([(base + 1, own), (base + 99, model_of(d + 1))]);
        for (j, (n, model)) in jobs.enumerate() {
            if (d + j) % WORKERS != w {
                continue;
            }
            operations.fetch_add(1, SeqCst);
            match s.admit(request(d, n, model), NOW, 0) {
                Ok(admission) => admitted.push((d, admission)),
                Err(e) => {
                    let allowed: &[(u16, &str)] = if model != own {
                        &[(401, "unknown_deal")]
                    } else if n == base + 1 {
                        &[(402, "not_covered"), (410, "closed")]
                    } else {
                        &[(402, "not_covered")]
                    };
                    assert!(
                        allowed.contains(&(e.status, e.code)),
                        "deal {d} request {n}: {e}"
                    );
                }
            }
        }
    }
    admitted
}

/// Completes admitted requests; the event view reads the `tee.request.closed`
/// of each invoice and refusal (P12).
fn complete(s: &Shared, admitted: &[(usize, Admission)], operations: &AtomicUsize) {
    for (d, admission) in admitted {
        let (d, n) = (*d, admission.n);
        let status = completion(n);
        let cert = (status != 0).then(|| certificate_of(d, n, status));
        let calls = s.finish(admission, cert, status != 0, None).unwrap();
        operations.fetch_add(1, SeqCst);
        match calls.as_slice() {
            [] => assert_eq!(status, 0, "deal {d} request {n}"),
            [call] => {
                let method = if status == 1 { "invoice" } else { "refusal" };
                assert_eq!(
                    (call.to, call.method.as_str(), call.body["n"].as_u64()),
                    (stream(d), method, Some(n))
                );
                let amount = if status == 1 { paid(n) } else { 0 };
                s.observe(event(
                    book_of(d),
                    "tee.request.closed",
                    closed(stream(d), n, status, amount),
                ))
                .unwrap();
                operations.fetch_add(1, SeqCst);
            }
            _ => panic!("deal {d} request {n}: {calls:?}"),
        }
        // A completion counts once.
        assert!(s
            .finish(admission, Some(certificate_of(d, n, 1)), true, None)
            .unwrap()
            .is_empty());
        operations.fetch_add(1, SeqCst);
    }
}

/// One group of deals: each round its workers race for its requests and
/// complete what they admitted, then each deal is funded back to `TARGET`.
fn group(s: &Shared, deals: &[usize], operations: &AtomicUsize) -> Vec<Kept> {
    let mut kept: Vec<Kept> = deals
        .iter()
        .map(|_| Kept {
            funded: TARGET,
            fundings: 1,
            ..Kept::default()
        })
        .collect();
    for round in 0..ROUNDS {
        let base = round * 100;
        let admitted: Vec<(usize, Admission)> = thread::scope(|scope| {
            let racers: Vec<_> = (0..WORKERS)
                .map(|w| scope.spawn(move || race(s, deals, base, w, operations)))
                .collect();
            racers
                .into_iter()
                .flat_map(|racer| racer.join().unwrap())
                .collect()
        });
        for d in deals {
            let numbers: BTreeSet<u64> = admitted
                .iter()
                .filter(|(x, a)| x == d && a.model == model_of(*d))
                .map(|(_, a)| a.n)
                .collect();
            // P10 at the boundary: exactly the covered requests, each once.
            assert_eq!(numbers.len() as u128, COVERED, "deal {d} round {round}");
            assert_eq!(
                admitted.iter().filter(|(x, _)| x == d).count(),
                numbers.len(),
                "deal {d} round {round}"
            );
        }
        thread::scope(|scope| {
            for part in admitted.chunks(admitted.len().div_ceil(WORKERS)) {
                scope.spawn(move || complete(s, part, operations));
            }
        });
        for (d, kept) in deals.iter().zip(&mut kept) {
            for (_, admission) in admitted.iter().filter(|(x, _)| x == d) {
                let n = admission.n;
                kept.used.insert(n);
                match completion(n) {
                    1 => {
                        // G8: a paid invoice, its commission and its report and payout routes.
                        kept.spent += u128::from(paid(n)) + 1 + REPORT + PAYOUT;
                        kept.closed.insert(n);
                    }
                    3 => {
                        kept.closed.insert(n);
                    }
                    _ => {}
                }
            }
            // The buyer funds the deal back to `TARGET` free money (G8).
            // G8: no reserve is held back, once or per funding or request.
            let costs = kept.spent;
            let top_up = TARGET + costs - kept.funded;
            kept.funded += top_up;
            kept.fundings += 1;
            s.observe(event(
                stream(*d),
                "tee.stream.funded",
                json!({"amount":top_up.to_string()}),
            ))
            .unwrap();
            // X1: the native balance the chain shows after that funding.
            s.stream_balance(&stream(*d), Some(keep() + kept.funded - kept.spent));
            operations.fetch_add(1, SeqCst);
        }
    }
    kept
}

#[test]
fn p18_many_threads_keep_every_count_exact_over_64_deals_in_4_books() {
    let (s, reads) = seller(DEALS);
    let operations = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let groups: Vec<Vec<usize>> = (0..4).map(|g| (g * 16..g * 16 + 16).collect()).collect();
    let started = Instant::now();
    let kept: Vec<Kept> = thread::scope(|scope| {
        // Meanwhile the view replays known deals, the dispatch
        // ticks and the tool state is saved; the guest clock keeps step
        // with the monotonic clock (P13).
        let background = scope.spawn(|| {
            let mut i = 0;
            while !stop.load(SeqCst) {
                let guest_ms = NOW * 1000 + started.elapsed().as_millis() as u64;
                s.apply_update(NOW * 1000, reads[i % DEALS].clone(), &at(guest_ms))
                    .unwrap();
                assert!(s.knows_handover(&stream(i % DEALS)));
                s.tick(NOW, 0);
                s.take_state();
                i += 1;
            }
        });
        let workers: Vec<_> = groups
            .iter()
            .map(|deals| scope.spawn(|| group(&s, deals, &operations)))
            .collect();
        let results: Vec<_> = workers.into_iter().map(|w| w.join()).collect();
        stop.store(true, SeqCst);
        background.join().unwrap();
        results.into_iter().flat_map(|r| r.unwrap()).collect()
    });
    let operations = operations.load(SeqCst);
    assert!(operations >= 10_000, "{operations} operations");
    // P10, P12: every deal's money, numbers and certificates are exact.
    for (d, kept) in kept.iter().enumerate() {
        let deal = s.deal(&stream(d)).unwrap();
        let state = deal.state();
        assert_eq!(
            (state.funding_count, state.balance),
            (kept.fundings, Some(keep() + kept.funded - kept.spent)),
            "deal {d}"
        );
        // Below the window of S1 a number is closed by `floor` alone.
        let floor = state.floor;
        let closed: BTreeSet<_> = kept.closed.iter().copied().filter(|n| *n > floor).collect();
        assert_eq!(state.closed, closed, "deal {d}");
        // P10, S1: a number at most the highest admitted one less 1,024 is
        // closed by that alone and kept no longer.
        let highest = kept.used.last().copied().unwrap_or(0);
        let window: BTreeSet<u64> = kept
            .used
            .iter()
            .copied()
            .filter(|n| highest - n < 1024)
            .collect();
        assert!(window.len() < kept.used.len(), "deal {d}");
        assert_eq!(state.used, window, "deal {d}");
        assert!(
            state.pending.is_empty() && state.unsent.is_empty(),
            "deal {d}"
        );
        assert_eq!(
            s.free_money(deal.rates.get().unwrap(), false, &state),
            TARGET,
            "deal {d}"
        );
    }
    // P8: each order took one handover fee from its own book's funds count,
    // and the slots count every admission of its profile.
    for (i, model) in MODELS.into_iter().enumerate() {
        let count = (50 - (DEALS / 4) as u128) * DEAL_NETWORK_FEE;
        assert_eq!(
            lock(&s.book_offers(model).unwrap())[profile_of(i)].funds,
            Some(count),
            "{model}"
        );
    }
    let each = (DEALS / 2) as u64 * COVERED as u64 * ROUNDS;
    assert_eq!(
        s.admitted(),
        BTreeMap::from([
            (PROVIDER.to_string(), each),
            (SECOND_PROVIDER.to_string(), each)
        ])
    );
    let program = s.program();
    for (i, model) in MODELS.into_iter().enumerate() {
        let provider = profile_of(i);
        let cap = s.pair_capacity(&program, model, provider);
        assert_eq!(
            s.free_slots(&program, provider, cap),
            5_000 - each,
            "{model}"
        );
    }
}

/// P8: two Books race for the last common slot of C_local: at most one
/// reserves it, and only that one gets an offer signed.
#[test]
fn p8_two_books_never_reserve_the_same_last_common_slot() {
    let (s, _) = seller(0);
    s.update_status(slots(1, 1)).unwrap();
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    let signs = |actions: Vec<Action>| {
        actions
            .into_iter()
            .filter_map(|action| match action {
                Action::SignOffer { model, body } => Some((model, body)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let first = signs(s.tick(NOW, 0));
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0].1["add_slots"], 1);
    // The slot stays reserved while the miner signs and after it signed.
    assert!(signs(s.tick(NOW, 0)).is_empty());
    let reply = json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])});
    s.signed_offer(&first[0].0, reply, NOW, 0).unwrap();
    assert!(signs(s.tick(NOW, 0)).is_empty());
}

/// P8: a `sell` in flight keeps its slot after its offer is withdrawn, until
/// the Book stored and deleted it or refused it: no other Book gets the slot
/// at the mere intent to withdraw.
#[test]
fn p8_a_withdrawn_sell_in_flight_keeps_the_last_common_slot() {
    for refused in [false, true] {
        let (s, _) = seller(0);
        s.update_status(slots(1, 1)).unwrap();
        for (i, model) in MODELS.into_iter().enumerate() {
            let offers = s.book_offers(model).unwrap();
            let mut offers = lock(&offers);
            let offer = offers.get_mut(profile_of(i)).unwrap();
            offer.funds = Some(0);
            offer.stored = None;
            offer.withdrawn_at_start = true;
        }
        let reply = json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])});
        assert_eq!(signs(&s.tick(NOW, 0)), 1);
        let i = MODELS
            .iter()
            .position(|model| s.signed_offer(model, reply.clone(), NOW, 0).is_ok())
            .unwrap();
        let method = |actions: Vec<Action>, method: &str| {
            actions.into_iter().find_map(|action| match action {
                Action::Wallet(call) if call.method == method => Some(call),
                _ => None,
            })
        };
        let sell = method(s.tick(NOW, 0), "sell").unwrap();
        let nonce = NOW * 1000 + 1;
        assert!(s.begin_send(&sell, nonce, NOW, 0));
        // The pair loses its qualification: its offer is withdrawn.
        let mut lost = slots(1, 1);
        lost["profiles"][profile_of(i)]["probe"][MODELS[i]]["ok"] = json!(false);
        s.update_status(lost).unwrap();
        assert!(method(s.tick(NOW, 0), "withdraw").is_some());
        assert_eq!(signs(&s.tick(NOW, 0)), 0, "the sell can still be stored");
        let seller = hex::encode(SELLER_WALLET);
        if refused {
            let data = json!({"to":hex::encode(BOOKS[i]),"nonce":nonce,"status":1});
            s.observe(event(SELLER_WALLET, "tee.call.failed", data))
                .unwrap();
        } else {
            let provider = hex::encode(provider_digest(profile_of(i)));
            let data = json!({"seller_wallet":seller,"provider":provider,"signed_at":NOW,
                "miner_pubkey":hex::encode(miner_key())});
            s.observe(event(BOOKS[i], "tee.offer.stored", data.clone()))
                .unwrap();
            assert_eq!(signs(&s.tick(NOW, 0)), 0, "the withdraw has no outcome");
            s.observe(event(BOOKS[i], "tee.offer.deleted", data))
                .unwrap();
        }
        assert_eq!(signs(&s.tick(NOW, 0)), 1, "the slot is free again");
    }
}

/// T section 10.9, M P8: a probe group is claimed only from unpromised
/// local slots, after the offers' reservations: a provider that finds none
/// gets no claim. A held claim is asked again at each dispatch until the
/// core answers its outcome; only then it returns to the pool, and the same
/// probe gives no new claim.
#[test]
fn t10_9_a_probe_group_is_claimed_only_from_unpromised_slots_and_held_until_its_outcome() {
    let (s, _) = seller(0);
    s.update_status(slots(4, 1)).unwrap();
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    // The miner accepted the applied config (T section 9.1).
    s.capacity_applied(1, Value::Null);
    // One slot of each provider is offered; the first provider's claim takes
    // the two left of C_local, so the second finds none.
    let first = claims(s.tick(NOW, 0));
    assert_eq!(first.len(), 1, "{first:?}");
    let claim = first[0].clone();
    assert_eq!(claim["probe_claim"]["slots"], 2);
    assert!(claims(s.tick(NOW, 0)).is_empty());
    // A running group keeps the claim, which is asked again at the next
    // dispatch; the answer that the group ended releases it.
    let id = claim["probe_claim"]["id"].clone();
    s.probe_claim_answer(
        &claim,
        &json!({"probe_claim":{"id":id,"done":false,"ok":false}}),
    );
    s.claims_due();
    assert_eq!(claims(s.tick(NOW, 0)), std::slice::from_ref(&claim));
    s.probe_claim_answer(
        &claim,
        &json!({"probe_claim":{"id":id,"done":true,"ok":false}}),
    );
    assert!(s.program().probe_claims.is_empty());
    // The terminal outcome releases the claim, but allocation cannot run
    // against the old status. After the fresh read, rotate to the next provider.
    assert!(claims(s.tick(NOW, 0)).is_empty());
    let read = s.begin_status_read().unwrap();
    s.update_status_from_read(read, slots(4, 1)).unwrap();
    let second = claims(s.tick(NOW, 0));
    assert_eq!(second.len(), 1, "{second:?}");
    assert_ne!(
        second[0]["probe_claim"]["provider"],
        claim["probe_claim"]["provider"]
    );
}

/// T §10.9: a probe group without an answer is claimed anew under another
/// identifier, each time after a longer pause, so a recovered provider is asked
/// again and a slow one still passes. The slots are counted once.
#[test]
fn t10_9_a_silent_probe_group_is_claimed_anew() {
    let (s, _) = seller(0);
    s.update_status(slots(4, 1)).unwrap();
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    // The miner accepted the applied config (T section 9.1).
    s.capacity_applied(1, Value::Null);
    let first = claims(s.tick(NOW, 0));
    assert_eq!(first.len(), 1);
    let held = first[0].clone();
    let provider = &held["probe_claim"]["provider"];
    let asked = |mono_ms: u64| {
        s.claims_due();
        let mut asked = claims(s.tick(NOW, mono_ms));
        asked.retain(|claim| claim["probe_claim"]["provider"] == *provider);
        asked
    };
    let total = s.reservations(&s.program()).total;
    assert_eq!(asked(14_999), std::slice::from_ref(&held));
    let twice = asked(15_000);
    assert_eq!((twice.len(), &twice[0]), (2, &held));
    let anew = twice[1].clone();
    let (old, new) = (&held["probe_claim"], &anew["probe_claim"]);
    assert_ne!(new["id"], old["id"]);
    for field in ["model", "total", "slots"] {
        assert_eq!(new[field], old[field]);
    }
    let answer = |claim: &Value, done: bool| {
        s.probe_claim_answer(
            claim,
            &json!({"probe_claim":{"id":claim["probe_claim"]["id"],"done":done,"ok":false}}),
        );
    };
    // The miner defers the new claim while the group before it ends.
    answer(&anew, true);
    assert_eq!(s.reservations(&s.program()).total, total);
    assert_eq!(asked(44_999), std::slice::from_ref(&held));
    // The group before it had ended already, so the new claim runs.
    let twice = asked(45_000);
    assert_eq!(twice.len(), 2);
    answer(&twice[1], false);
    assert_eq!(asked(45_001), std::slice::from_ref(&twice[1]));
    assert_eq!(s.reservations(&s.program()).total, total);
    answer(&twice[1], true);
    assert!(s.reservations(&s.program()).total < total);
    // The group ended, so the pauses of the provider's next one start anew.
    let mut next = None;
    for round in 1..9 {
        let mut status = slots(4, 1);
        for profile in status["profiles"].as_object_mut().unwrap().values_mut() {
            for probe in profile["probe"].as_object_mut().unwrap().values_mut() {
                probe["request_id"] = json!(hex::encode([round; 16]));
            }
        }
        let read = s.begin_status_read().unwrap();
        s.update_status_from_read(read, status).unwrap();
        for claim in claims(s.tick(NOW, 45_002)) {
            if claim["probe_claim"]["provider"] == *provider {
                next = Some(claim);
            } else {
                answer(&claim, true);
            }
        }
        if next.is_some() {
            break;
        }
    }
    let next = next.expect("the provider is probed again");
    assert_eq!(asked(60_001), std::slice::from_ref(&next));
    assert_eq!(asked(60_002).len(), 2);
}

#[test]
fn t10_9_old_or_pending_probe_is_not_renewal_evidence() {
    let (s, _) = seller(0);
    let mut snapshot = slots(4, 1);
    let probe = &mut snapshot["profiles"][PROVIDER]["probe"][MODEL];
    probe["at"] = json!(NOW * 1000);
    s.update_status(snapshot.clone()).unwrap();
    assert!(!s.program().revalidated(PROVIDER, MODEL, NOW, NOW + 2));
    snapshot["profiles"][PROVIDER]["probe"][MODEL]["at"] = json!((NOW + 1) * 1000);
    snapshot["profiles"][PROVIDER]["probe"][MODEL]["ok"] = json!(false);
    s.update_status(snapshot.clone()).unwrap();
    assert!(!s.program().revalidated(PROVIDER, MODEL, NOW, NOW + 2));
    snapshot["profiles"][PROVIDER]["probe"][MODEL]["ok"] = json!(true);
    s.update_status(snapshot).unwrap();
    assert!(s.program().revalidated(PROVIDER, MODEL, NOW, NOW + 2));
    assert!(!s.program().revalidated(PROVIDER, MODEL, NOW, NOW));
}

/// T section 10.9, M P8: a claim made while no offer can be signed, as at a
/// start before the registration, still leaves each provider the room of its
/// prior qualified limit, so the offers are signed once the registration
/// comes while the group runs.
#[test]
fn t10_9_a_claim_before_the_first_offer_leaves_the_prior_qualified_room() {
    let (s, _) = seller(0);
    s.update_status(slots(4, 1)).unwrap();
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    s.capacity_applied(1, Value::Null);
    let registration = s.program().registration.take();
    let actions = s.tick(NOW, 0);
    assert_eq!(signs(&actions), 0);
    let first = claims(actions);
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0]["probe_claim"]["slots"], 2);
    s.program().registration = registration;
    assert!(signs(&s.tick(NOW, 0)) > 0);
}

/// T section 10.9: a claim the core defers is not claimed again for another
/// model of the same provider: each pair waits for a newer probe of its own,
/// so two models of one provider do not claim in turn without end.
#[test]
fn t10_9_a_deferred_claim_waits_for_a_newer_probe_of_each_pair() {
    let (s, _) = seller(0);
    let mut status = slots(4, 1);
    for (i, model) in MODELS.into_iter().enumerate() {
        status["profiles"][profile_of(i)]["probe"][model]["request_id"] =
            json!(hex::encode([i as u8 + 1; 16]));
    }
    s.update_status(status).unwrap();
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    s.capacity_applied(1, Value::Null);
    let mut claimed = Vec::new();
    for _ in 0..8 {
        for claim in claims(s.tick(NOW, 0)) {
            let id = claim["probe_claim"]["id"].clone();
            s.probe_claim_answer(
                &claim,
                &json!({"probe_claim":{"id":id,"done":true,"ok":false}}),
            );
            claimed.push((
                claim["probe_claim"]["provider"].clone(),
                claim["probe_claim"]["model"].clone(),
            ));
        }
    }
    let mut once = claimed.clone();
    once.sort_by_key(|pair| pair.1.to_string());
    once.dedup();
    assert_eq!(once.len(), claimed.len(), "{claimed:?}");
}

/// T section 10.9: a provider that slows down under a higher trial fails it every time. Its
/// recovery passes, but starts no second trial: the next one waits for a later group of the
/// pair, as of a renewal, and until the slot that the provider has shown is taken. It goes half
/// of the way to the level that failed.
#[test]
fn t10_9_a_failed_trial_is_not_claimed_again_after_its_own_recovery() {
    let (s, _) = seller(0);
    // Without a registration no offer holds the provider's place, so its recovery can run.
    s.program().registration.take();
    let mut status = slots(4, 1);
    status["profiles"][PROVIDER]["models"] = json!([MODEL]);
    status["profiles"][SECOND_PROVIDER]["ready"] = json!(false);
    s.update_status(status.clone()).unwrap();
    without_offers(&s);
    let mut groups = 0;
    // Status reads of a miner whose higher groups all fail and whose other groups all pass.
    let mut run = |status: &mut Value| {
        let mut totals = Vec::new();
        for _ in 0..8 {
            for claim in claims(s.tick(NOW, 0)) {
                let claimed = &claim["probe_claim"];
                let ok = claimed["total"] == 1;
                groups += 1;
                totals.push(claimed["total"].as_u64().unwrap());
                status["profiles"][PROVIDER]["probe"][MODEL] = json!({"ok":ok,
                    "request_id":hex::encode([0x20 + groups; 16]),"at":(NOW + 1) * 1000});
                s.probe_claim_answer(
                    &claim,
                    &json!({"probe_claim":{"id":claimed["id"],"done":true,"ok":ok}}),
                );
            }
            let read = s.begin_status_read().unwrap();
            s.update_status_from_read(read, status.clone()).unwrap();
        }
        totals
    };
    let first = run(&mut status);
    assert_eq!(first.len(), 2, "{first:?}");
    assert!(first[0] > 1 && first[1] == 1, "{first:?}");
    // A later group of the pair is the next trigger.
    status["profiles"][PROVIDER]["probe"][MODEL]["request_id"] = json!(hex::encode([0x1f; 16]));
    let read = s.begin_status_read().unwrap();
    s.update_status_from_read(read, status.clone()).unwrap();
    assert!(run(&mut status).is_empty());
    assert!(s.claim_extra(PROVIDER));
    let second = run(&mut status);
    assert_eq!(second, [2], "{first:?}");
}

/// T section 10.9, M P8: after a start, a probe group of the earlier start
/// that the status still shows running holds new capacity, until a status
/// read shows it ended.
#[test]
fn t10_9_after_a_restart_a_running_group_holds_capacity_until_the_status_shows_its_end() {
    let (s, _) = seller(0);
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    s.capacity_applied(1, Value::Null);
    let mut running = slots(4, 1);
    running["profiles"][PROVIDER]["probe"][MODEL]["at"] = Value::Null;
    // A fresh seller program: its first status read shows the group running.
    s.program().probes_reconciled = false;
    s.update_status(running.clone()).unwrap();
    let actions = s.tick(NOW, 0);
    assert!(signs(&actions) == 0 && claims(actions).is_empty());
    s.update_status(running).unwrap();
    assert_eq!(signs(&s.tick(NOW, 0)), 0);
    // The status shows the group ended: capacity is free again.
    let mut ended = slots(4, 1);
    ended["profiles"][PROVIDER]["probe"][MODEL]["at"] = json!(NOW * 1000);
    s.update_status(ended).unwrap();
    assert!(signs(&s.tick(NOW, 0)) > 0);
}

/// T section 10.9 and section 18 (probe before `sell`): while this seller's
/// claimed higher trial of a pair is pending or failed, and while the
/// recovery probe after it runs, the pair keeps its offer at the prior
/// qualified bound; a pending probe of an unclaimed pair gives no offer,
/// and a later failed group invalidates the prior qualification.
#[test]
fn t10_9_a_pending_or_failed_higher_trial_keeps_the_prior_qualified_offer() {
    let (s, _) = seller(0);
    s.update_status(slots(4, 1)).unwrap();
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    s.capacity_applied(1, Value::Null);
    let first = s.tick(NOW, 0);
    let claim = claims(first.clone()).remove(0);
    let provider = claim["probe_claim"]["provider"]
        .as_str()
        .unwrap()
        .to_owned();
    let model = claim["probe_claim"]["model"].as_str().unwrap().to_owned();
    let other = first
        .iter()
        .find_map(|action| match action {
            Action::SignOffer { model: other, .. }
                if MODELS
                    .iter()
                    .position(|m| m == other)
                    .is_some_and(|i| profile_of(i) != provider) =>
            {
                Some(other.clone())
            }
            _ => None,
        })
        .unwrap();
    let other_provider = profile_of(MODELS.iter().position(|m| *m == other).unwrap());
    // The status `probe` of the claimed pair, with the other pair's probe
    // pending: whether each is signed again.
    let signed = |probe: Value| {
        let mut status = slots(4, 1);
        status["profiles"][provider.as_str()]["probe"][model.as_str()] = probe.clone();
        status["profiles"][other_provider]["probe"][other.as_str()] =
            json!({"ok":false,"request_id":null,"at":null});
        s.update_status(status).unwrap();
        for (i, book) in MODELS.into_iter().enumerate() {
            let offers = s.book_offers(book).unwrap();
            lock(&offers).get_mut(profile_of(i)).unwrap().pending = None;
        }
        let signed: Vec<String> = s
            .tick(NOW, 0)
            .into_iter()
            .filter_map(|action| match action {
                Action::SignOffer { model, .. } => Some(model),
                _ => None,
            })
            .collect();
        (signed.contains(&model), signed.contains(&other))
    };
    let pending = json!({"ok":false,"request_id":null,"at":null});
    assert_eq!(signed(pending.clone()), (true, false));
    let failed = json!({"ok":false,"request_id":hex::encode([8;16]),"at":NOW * 1000});
    assert_eq!(signed(failed.clone()), (true, false));
    let id = claim["probe_claim"]["id"].clone();
    s.probe_claim_answer(
        &claim,
        &json!({"probe_claim":{"id":id,"done":true,"ok":false}}),
    );
    assert_eq!(signed(failed), (true, false));
    // The recovery probe after the failed trial.
    assert_eq!(signed(pending), (true, false));
    // A later failed group of the pair.
    let again = json!({"ok":false,"request_id":hex::encode([9;16]),"at":NOW * 1000});
    assert_eq!(signed(again), (false, false));
}

fn claims(actions: Vec<Action>) -> Vec<Value> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            Action::ProbeClaim { body } => Some(body),
            _ => None,
        })
        .collect()
}
fn signs(actions: &[Action]) -> usize {
    actions
        .iter()
        .filter(|action| matches!(action, Action::SignOffer { .. }))
        .count()
}

/// P8, P19: the `sell` of a withdrawn offer holds its slot while the Book can
/// still store it. A refusal, and the execution of a later call of the wallet,
/// after which AVM never runs it (W1), give the slot to another book at once.
#[test]
fn p8_a_sell_that_cannot_be_stored_any_more_gives_its_slot_back() {
    for refused in [false, true] {
        let (s, _) = seller(0);
        s.update_status(slots(1, 1)).unwrap();
        for (i, model) in MODELS.into_iter().enumerate() {
            let offers = s.book_offers(model).unwrap();
            let mut offers = lock(&offers);
            let offer = offers.get_mut(profile_of(i)).unwrap();
            offer.funds = Some(0);
            offer.stored = None;
            offer.withdrawn_at_start = true;
        }
        let reply = json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])});
        assert_eq!(signs(&s.tick(NOW, 0)), 1);
        let i = MODELS
            .iter()
            .position(|model| s.signed_offer(model, reply.clone(), NOW, 0).is_ok())
            .unwrap();
        let sent = |method: &str, nonce: u64| {
            let call = s.tick(NOW, 0).into_iter().find_map(|action| match action {
                Action::Wallet(call) if call.method == method => Some(call),
                _ => None,
            });
            assert!(s.begin_send(&call.expect(method), nonce, NOW, 0));
        };
        let wallet = |name: &str, nonce: u64, status: u64| {
            let data =
                json!({"nonce":nonce,"to":hex::encode(BOOKS[i]),"value":"0","status":status});
            s.observe(event(SELLER_WALLET, name, data)).unwrap();
        };
        let (sell, withdraw) = (NOW * 1000 + 1, NOW * 1000 + 2);
        sent("sell", sell);
        let mut lost = slots(1, 1);
        lost["profiles"][profile_of(i)]["probe"][MODELS[i]]["ok"] = json!(false);
        s.update_status(lost).unwrap();
        sent("withdraw", withdraw);
        assert_eq!(signs(&s.tick(NOW, 0)), 0, "the Book can still store it");
        if refused {
            wallet("tee.wallet.sent", sell, 0);
            assert_eq!(signs(&s.tick(NOW, 0)), 0, "the Book can still store it");
            wallet("tee.call.failed", sell, FULL);
        } else {
            wallet("tee.wallet.sent", withdraw, 0);
        }
        assert_eq!(signs(&s.tick(NOW, 0)), 1, "refused: {refused}");
    }
}

/// P10, S1, P18: two requests of one deal pass the first check together;
/// under the deal's lock the second one admitted is checked against the
/// first: none is at most the highest admitted number less 1,024 and none is
/// at least 1,024 above the lowest one running.
#[test]
fn p10_concurrent_admissions_of_one_deal_stay_within_the_request_window() {
    for (slow, fast) in [(1u64, 1025u64), (1025, 1)] {
        let (s, _) = seller(1);
        let (paused, stopped) = mpsc::channel();
        let (resume, resumed) = mpsc::channel::<()>();
        let shared = s.clone();
        // The slow request stops after its first check, where it holds no lock.
        let waiting = thread::spawn(move || {
            HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    paused.send(()).unwrap();
                    let _ = resumed.recv_timeout(WAIT);
                }));
            });
            shared
                .admit(request(0, slow, model_of(0)), NOW, 0)
                .map(|a| a.n)
                .map_err(|e| (e.status, e.code))
        });
        stopped
            .recv_timeout(WAIT)
            .expect("the slow request passes its first check");
        assert_eq!(
            s.admit(request(0, fast, model_of(0)), NOW, 0).unwrap().n,
            fast
        );
        resume.send(()).unwrap();
        assert_eq!(
            waiting.join().unwrap(),
            Err((410, "closed")),
            "{slow} after {fast}"
        );
        let deal = s.deal(&stream(0)).unwrap();
        let state = deal.state();
        assert_eq!(state.used, BTreeSet::from([fast]));
        assert_eq!(state.pending.keys().copied().collect::<Vec<_>>(), [fast]);
    }
}

/// P8: a request counts against the free slots from its admission until a
/// `slots` read that began after the miner answered the request's head.
#[test]
fn p8_a_request_counts_against_the_free_slots_until_a_read_begun_after_its_head() {
    let (s, _) = seller(1);
    s.update_status(slots(1, 1)).unwrap();
    let free = || {
        let program = s.program();
        let cap = s.pair_capacity(&program, model_of(0), PROVIDER);
        s.free_slots(&program, PROVIDER, cap)
    };
    s.admit(request(0, 1, model_of(0)), NOW, 0).unwrap();
    assert_eq!(free(), 0, "the admission takes the last slot");
    // A read begun after the admission that the miner answers before the
    // admitted request reaches it.
    let read = s.begin_status_read().unwrap();
    s.update_status_from_read(read, slots(1, 1)).unwrap();
    assert_eq!(free(), 0, "the slot stays taken until the head is answered");
    // The miner answers the head; a read begun after it counts the request.
    s.head_answered(PROVIDER);
    let read = s.begin_status_read().unwrap();
    s.update_status_from_read(read, slots(1, 0)).unwrap();
    assert_eq!(free(), 0);
    // After the request ends, the next read frees its slot.
    let read = s.begin_status_read().unwrap();
    s.update_status_from_read(read, slots(1, 1)).unwrap();
    assert_eq!(free(), 1);
}

/// B4: a canonical deployment whose `buyer_pubkey` has 32 bytes that are not
/// an Ed25519 point.
fn bad_key_deployment(i: usize) -> Event {
    let key = (0u8..=255)
        .map(|b| [b; 32])
        .find(|k| VerifyingKey::from_bytes(k).is_err())
        .expect("a 32-byte value that is no Ed25519 point");
    let mut fields = deal_fields(stream(i));
    fields["provider"] = json!(profile_of(i));
    fields["buyer_pubkey"] = json!(hex::encode(key));
    event(book_of(i), "tee.stream.deployed", pack(&fields))
}

#[test]
fn p10_a_deployment_with_an_invalid_buyer_key_keeps_the_rest_of_its_batch() {
    let (s, _) = seller(1);
    let funded = || s.deal(&stream(0)).unwrap().state().funding_count;
    let before = funded();
    let batch = vec![
        bad_key_deployment(1),
        event(stream(0), "tee.stream.funded", json!({"amount":"1000"})),
    ];
    let applied = s.apply_update(NOW * 1000, batch, &FakeClock::default());
    assert_eq!(funded(), before + 1, "the other deal's funding is applied");
    assert!(applied.is_ok());
}

#[test]
fn p16_a_deal_with_an_invalid_buyer_key_is_tracked_and_its_requests_get_401() {
    let (s, _) = seller(1);
    let funds = || {
        lock(&s.book_offers(model_of(1)).unwrap())[profile_of(1)]
            .funds
            .unwrap()
    };
    set_backing(&s, model_of(1), profile_of(1), DEAL_NETWORK_FEE);
    let before = funds();
    for e in [
        bad_key_deployment(1),
        event(stream(1), "tee.stream.funded", json!({"amount":"700"})),
        event(stream(1), "tee.stream.handover", handover()),
    ] {
        s.observe(e).unwrap();
    }
    // P16: it is handed over, and P8: its order took the handover fee.
    assert!(s.queued().iter().any(
        |action| matches!(action, Action::Handover { stream: address, .. } if *address == stream(1))
    ));
    assert_eq!(funds(), before - DEAL_NETWORK_FEE);
    assert_eq!(s.deal(&stream(1)).unwrap().state().funding_count, 1);
    let refused = s.admit(request(1, 1, model_of(1)), NOW, 0).unwrap_err();
    assert_eq!((refused.status, refused.code), (401, "bad_signature"));
}

#[test]
fn p10_a_malformed_event_in_the_middle_of_a_batch_is_skipped() {
    let (s, _) = seller(1);
    let funded = |i| s.deal(&stream(i)).map(|deal| deal.state().funding_count);
    let before = funded(0).unwrap();
    // The event view: the events before and after the malformed one apply.
    let batch = vec![
        event(stream(0), "tee.stream.funded", json!({"amount":"500"})),
        event(
            book_of(0),
            "tee.request.closed",
            json!({"stream":"not hex"}),
        ),
        event(stream(0), "tee.stream.funded", json!({"amount":"700"})),
    ];
    let applied = s.apply_update(NOW * 1000, batch, &FakeClock::default());
    assert_eq!(funded(0), Some(before + 2));
    assert!(applied.is_ok());
    // The event view: a deal's read with a malformed funding keeps the
    // deployment and the handover.
    let mut fields = deal_fields(stream(1));
    fields["provider"] = json!(profile_of(1));
    fields["buyer_pubkey"] = json!(hex::encode(buyer_key(1).verifying_key().to_bytes()));
    s.observe(event(book_of(1), "tee.stream.deployed", pack(&fields)))
        .unwrap();
    let read = vec![
        event(stream(1), "tee.stream.funded", json!({"amount":"many"})),
        event(stream(1), "tee.stream.handover", handover()),
    ];
    let applied = s.apply_update(NOW * 1000, read, &at(NOW * 1000));
    assert!(s.knows_handover(&stream(1)));
    assert_eq!(funded(1), Some(0));
    assert!(applied.is_ok());
}

#[test]
fn p15_only_a_live_funded_deal_gets_a_close() {
    let (s, _) = seller(1);
    let closes = || -> Vec<[u8; 64]> {
        s.tick(NOW, 0)
            .into_iter()
            .filter_map(|action| match action {
                Action::Wallet(call) if call.method == "close" => Some(call.to),
                _ => None,
            })
            .collect()
    };
    // A restarted seller program whose event view did not replay these two
    // deals; the seller's silence passed since their deployments, and the book
    // ended deal 1 before the restart.
    let deployment = |i| {
        let mut fields = deal_fields(stream(i));
        fields["provider"] = json!(profile_of(i));
        fields["buyer_pubkey"] = json!(hex::encode(buyer_key(i).verifying_key().to_bytes()));
        let mut deployed = event(book_of(i), "tee.stream.deployed", pack(&fields));
        deployed.block_time = NOW - 4000;
        deployed
    };
    let ended = json!({"stream":hex::encode(stream(1)),
        "seller_wallet":hex::encode(SELLER_WALLET),"handover":true});
    let read = NOW * 1000;
    let clock = at(read);
    s.apply_update(
        read,
        vec![
            deployment(1),
            event(stream(1), "tee.stream.handover", handover()),
            event(book_of(1), "tee.stream.ended", ended),
        ],
        &clock,
    )
    .unwrap();
    // P15 holds once the event view applies the open deal's deployment and
    // its first funding (B5).
    s.observe(deployment(2)).unwrap();
    let mut funded = event(stream(2), "tee.stream.funded", json!({"amount":"1000"}));
    funded.block_time = NOW - 4000;
    s.observe(funded).unwrap();
    assert_eq!(closes(), vec![stream(2)]);
}

/// G8, X1: free money is the stream's actual native balance less its
/// admitted requests not yet settled; events alone move
/// none of it, and an unknown balance gives none.
#[test]
fn g8_free_money_follows_the_actual_stream_balance() {
    let (s, _) = seller(1);
    let deal = s.deal(&stream(0)).unwrap();
    let free = || s.free_money(deal.rates.get().unwrap(), false, &deal.state());
    assert_eq!(free(), TARGET);
    for n in 1..=50 {
        let (status, amount) = if n % 2 == 0 { (3, 0) } else { (1, 0) };
        s.observe(event(
            book_of(0),
            "tee.request.closed",
            closed(stream(0), n, status, amount),
        ))
        .unwrap();
    }
    assert_eq!(free(), TARGET, "refusals and zero payments");
    s.observe(event(
        stream(0),
        "tee.stream.funded",
        json!({"amount":"1000"}),
    ))
    .unwrap();
    assert_eq!(free(), TARGET, "a funding counts only through the balance");
    s.observe(event(
        book_of(0),
        "tee.request.closed",
        closed(stream(0), 51, 1, 150),
    ))
    .unwrap();
    assert_eq!(free(), TARGET, "an invoice counts only through the balance");
    let debit = 150 + 1 + REPORT + PAYOUT;
    s.stream_balance(&stream(0), Some(keep() + TARGET - debit));
    assert_eq!(free(), TARGET - debit);
    s.stream_balance(&stream(0), None);
    assert_eq!(free(), 0, "an unknown balance");
}

/// G8, P10: a top-up of a deal races the admissions of that deal. Every
/// refusal is `402 not_covered`, the funding counts once, and once both end
/// exactly the requests the final balance covers are admitted in total: no
/// request beyond the funds and no funds lost.
#[test]
fn g8_a_top_up_racing_admissions_of_its_deal_never_overserves() {
    const TOP_UP: u128 = 4 * COST;
    for round in 0..100 {
        let (s, _) = seller(1);
        let before = s.deal(&stream(0)).unwrap().state().funding_count;
        let s = &s;
        let admit = |n: u64| match s.admit(request(0, n, MODEL), NOW, 0) {
            Ok(_) => true,
            Err(e) => {
                assert_eq!((e.status, e.code), (402, "not_covered"), "round {round}");
                false
            }
        };
        let raced = thread::scope(|scope| {
            let top_up = scope.spawn(move || {
                s.observe(event(
                    stream(0),
                    "tee.stream.funded",
                    json!({"amount":TOP_UP.to_string()}),
                ))
                .unwrap();
                // X1: the native balance after that funding.
                s.stream_balance(&stream(0), Some(keep() + TARGET + TOP_UP));
            });
            let admitted = (1..=12).filter(|n| admit(*n)).count();
            top_up.join().unwrap();
            admitted
        });
        let later = (13..=24).filter(|n| admit(*n)).count();
        assert_eq!(
            raced + later,
            (COVERED + 4) as usize,
            "round {round}: {raced} raced, {later} later"
        );
        let deal = s.deal(&stream(0)).unwrap();
        let state = deal.state();
        assert_eq!(state.funding_count, before + 1, "round {round}");
        assert_eq!(
            s.free_money(deal.rates.get().unwrap(), false, &state),
            TARGET + TOP_UP - (COVERED + 4) * COST
        );
    }
}

/// P10, C2, G8: the first money of a deal at the prices and fees of the market covers one request
/// at a time. Those sent beside it are `402 not_covered` and hold nothing, and the money of a
/// top-up admits the next one while the first still runs.
#[test]
fn p10_a_fresh_deal_of_the_market_covers_one_request_at_a_time() {
    use tee_market_api::{economics, CALLBACK_FEE, FEE_UNIT, INIT_FEE};
    let (mut s, _) = seller(0);
    Arc::get_mut(&mut s).unwrap().fees = Fees::market();
    let mut fields = deal_fields(stream(0));
    fields["buyer_pubkey"] = json!(hex::encode(buyer_key(0).verifying_key().to_bytes()));
    fields["prices"] = json!([1_000_000_000, 500_000_000, 4_000_000_000_u64]);
    fields["context_length"] = json!(131_072);
    for event in [
        event(book_of(0), "tee.stream.deployed", pack(&fields)),
        event(book_of(0), "tee.stream.rates", rates(&fields)),
        event(stream(0), "tee.stream.funded", json!({"amount":"0"})),
        event(stream(0), "tee.stream.handover", handover()),
    ] {
        s.observe(event).unwrap();
    }
    let deal = s.deal(&stream(0)).unwrap();
    let rates = deal.rates.get().unwrap();
    // C2: one million tokens at the highest price, with the fees of the opening.
    let opening = economics::checked_min_opening_money_for_rates(rates, 4 * FEE_UNIT, 50).unwrap();
    let balance = opening
        - INIT_FEE
        - CALLBACK_FEE
        - economics::stream_deploy_route_for_rates(rates)
        - economics::stream_opening_routes_for_rates(rates);
    s.stream_balance(&stream(0), Some(balance));
    let free = || s.free_money(rates, false, &deal.state());
    let ask = |n| {
        let mut request = request(0, n, model_of(0));
        let body = json!({"model":model_of(0),"messages":[],"stream":true,"max_tokens":400});
        request.body = serde_json::to_vec(&body).unwrap();
        s.admit(request, NOW, 0)
            .map(|admitted| admitted.cost)
            .map_err(|refused| (refused.status, refused.code))
    };
    // 130,672 input and 400 output tokens, their commission, the report and the payout.
    let cost = 132_272_000 + 661_360 + 3 * FEE_UNIT + 2 * FEE_UNIT;
    let before = free();
    assert!((cost..2 * cost).contains(&before), "{before}");
    assert_eq!(ask(1), Ok(cost));
    for n in 2..=10 {
        assert_eq!(ask(n), Err((402, "not_covered")), "request {n}");
    }
    assert_eq!(free(), before - cost, "a refused request holds nothing");
    s.stream_balance(&stream(0), Some(balance + cost));
    assert_eq!(ask(11), Ok(cost));
    assert_eq!(ask(12), Err((402, "not_covered")));
}

/// G8, S3: a balance that covers the G3 requests only without what the
/// Stream's invoice keeps is not free money; the request gets 402.
#[test]
fn g8_the_streams_invoice_keep_is_not_free_money() {
    let (s, _) = seller(1);
    let deal = s.deal(&stream(0)).unwrap();
    s.stream_balance(&stream(0), Some(TARGET));
    assert_eq!(
        s.free_money(deal.rates.get().unwrap(), false, &deal.state()),
        0
    );
    let refused = s.admit(request(0, 1, model_of(0)), NOW, 0).unwrap_err();
    assert_eq!((refused.status, refused.code), (402, "not_covered"));
    s.stream_balance(&stream(0), Some(keep() + COST - 1));
    let refused = s.admit(request(0, 1, model_of(0)), NOW, 0).unwrap_err();
    assert_eq!((refused.status, refused.code), (402, "not_covered"));
    s.stream_balance(&stream(0), Some(keep() + COST));
    assert!(s.admit(request(0, 1, model_of(0)), NOW, 0).is_ok());
}

fn invoice_report_seller(price: u64) -> Arc<Shared> {
    let (mut seller, _) = seller(0);
    let fees = &mut Arc::get_mut(&mut seller).unwrap().fees;
    fees.payout = Fees::market().payout;
    // A deal that itself pays for the report of its invoice.
    fees.invoice_report = tee_market_api::ROUTE;
    let stream = stream(0);
    let mut fields = deal_fields(stream);
    fields["buyer_pubkey"] = json!(hex::encode(buyer_key(0).verifying_key().to_bytes()));
    fields["prices"] = json!([price, price, price]);
    fields["context_length"] = json!(1);
    set_backing(&seller, model_of(0), profile_of(0), DEAL_NETWORK_FEE);
    for event in [
        event(book_of(0), "tee.stream.deployed", pack(&fields)),
        event(book_of(0), "tee.stream.rates", rates(&fields)),
        event(stream, "tee.stream.funded", json!({"amount":"0"})),
        event(stream, "tee.stream.handover", handover()),
    ] {
        seller.observe(event).unwrap();
    }
    seller
}

#[test]
fn g8_invoice_report_positive_payment_is_required_for_admission() {
    let s = invoice_report_seller(1_000_000);
    let pre_report_cost = 1 + 1 + tee_market_api::PAYOUT_FEE;
    let balance = tee_market_api::economics::invoice_keep() + pre_report_cost;
    assert_eq!(balance, keep() + pre_report_cost);
    s.stream_balance(&stream(0), Some(balance));
    let refused = s.admit(request(0, 1, model_of(0)), NOW, 0).unwrap_err();
    assert_eq!((refused.status, refused.code), (402, "not_covered"));

    s.stream_balance(&stream(0), Some(balance + tee_market_api::ROUTE));
    let admitted = s.admit(request(0, 1, model_of(0)), NOW, 0).unwrap();
    assert_eq!(admitted.cost, pre_report_cost + tee_market_api::ROUTE);
    let refused = s.admit(request(0, 2, model_of(0)), NOW, 0).unwrap_err();
    assert_eq!((refused.status, refused.code), (402, "not_covered"));
}

#[test]
fn g8_invoice_report_zero_payment_is_required_for_admission() {
    let s = invoice_report_seller(0);
    let balance = tee_market_api::economics::invoice_keep();
    assert_eq!(balance, keep());
    s.stream_balance(&stream(0), Some(balance));
    let refused = s.admit(request(0, 1, model_of(0)), NOW, 0).unwrap_err();
    assert_eq!((refused.status, refused.code), (402, "not_covered"));

    s.stream_balance(&stream(0), Some(balance + tee_market_api::ROUTE));
    let admitted = s.admit(request(0, 1, model_of(0)), NOW, 0).unwrap();
    assert_eq!(admitted.cost, tee_market_api::ROUTE);
}

#[test]
fn g8_invoice_report_is_counted_for_a_restored_invoice() {
    let s = invoice_report_seller(0);
    s.restore_state(&json!({"unsent":[{
        "stream":hex::encode(stream(0)), "n":1, "method":"invoice",
        "cert":certificate_of(0, 1, 1), "cost":"0", "sequence":1,"completed_ms":0,"due":false,"nonce":null,"settled":false
    }]}))
    .unwrap();

    let route = tee_market_api::ROUTE;
    s.stream_balance(&stream(0), Some(keep() + route));
    let refused = s.admit(request(0, 2, model_of(0)), NOW, 0).unwrap_err();
    assert_eq!((refused.status, refused.code), (402, "not_covered"));

    s.stream_balance(&stream(0), Some(keep() + 2 * route));
    assert_eq!(
        s.admit(request(0, 2, model_of(0)), NOW, 0).unwrap().cost,
        route
    );
}

#[test]
fn b5_an_order_consumes_the_committed_slot_backing() {
    let (s, _) = seller(1);
    let committed = DEAL_NETWORK_FEE + 7;
    let funds = || {
        lock(&s.book_offers(model_of(1)).unwrap())[profile_of(1)]
            .funds
            .unwrap()
    };
    set_backing(&s, model_of(1), profile_of(1), committed);
    let before = funds();
    s.observe(bad_key_deployment(1)).unwrap();
    assert_eq!(funds(), before - committed);
}

/// B5: install the original backing of a stored offer.
fn set_backing(s: &Shared, model: &str, provider: &str, backing: u128) {
    lock(&s.book_offers(model).unwrap())
        .get_mut(provider)
        .unwrap()
        .stored = Some(StoredVersion {
        signed_at: NOW,
        block_time: NOW,
        terms: Some(StoredTerms {
            backing,
            expires_at: NOW + 300,
        }),
    });
}

/// T §10.9 and M P6/P8: the first group starts at one before registration
/// after P2 application. Its sole common slot stays held through a pending
/// reply, and terminal failure can be retried at the same level.
#[test]
fn p8_first_and_recovery_claims_at_one_before_registration() {
    let (s, _) = seller(0);
    s.program().registration.take();
    let mut status = slots(1, 1);
    status["profiles"][PROVIDER]["models"] = json!([MODEL]);
    status["profiles"][PROVIDER]["probe"] = Value::Null;
    status["profiles"][SECOND_PROVIDER]["ready"] = json!(false);
    status["profiles"][SECOND_PROVIDER]["probe"] = Value::Null;
    s.update_status(status.clone()).unwrap();
    assert!(claims(s.tick(NOW, 0)).is_empty());
    s.capacity_applied(1, Value::Null);

    assert!(claims(s.tick(NOW, 0)).is_empty());
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
    }
    let mut no_room = status.clone();
    no_room["slots"]["free"] = json!(0);
    s.update_status(no_room).unwrap();
    assert!(claims(s.tick(NOW, 0)).is_empty());
    s.update_status(status.clone()).unwrap();

    let actions = s.tick(NOW, 0);
    assert_eq!(signs(&actions), 0);
    let first = claims(actions);
    assert_eq!(first.len(), 1);
    let claim = &first[0]["probe_claim"];
    assert_eq!(claim["model"], MODEL);
    assert_eq!(claim["total"], 1);
    assert_eq!(claim["slots"], 1);
    s.probe_claim_answer(
        &first[0],
        &json!({"probe_claim":{"id":claim["id"],"done":false,"ok":false}}),
    );
    assert_eq!(s.reservations(&s.program()).total, 1);
    s.claims_due();
    assert_eq!(claims(s.tick(NOW, 0)), first);
    s.probe_claim_answer(
        &first[0],
        &json!({"probe_claim":{"id":claim["id"],"done":true,"ok":false}}),
    );
    assert_eq!(s.reservations(&s.program()).total, 0);
    assert!(claims(s.tick(NOW, 0)).is_empty());

    status["profiles"][PROVIDER]["probe"][MODEL] =
        json!({"request_id":hex::encode([9;16]),"ok":false,"at":NOW * 1000 + 1});
    let read = s.begin_status_read().unwrap();
    s.update_status_from_read(read, status).unwrap();
    // At least a second after the failure.
    assert!(claims(s.tick(NOW + 1, 0)).is_empty());
    let next = claims(s.tick(NOW + 2, 0));
    assert_eq!(next.len(), 1);
    assert_ne!(next[0]["probe_claim"]["id"], claim["id"]);
    assert_eq!(next[0]["probe_claim"]["total"], 1);
    assert_eq!(next[0]["probe_claim"]["slots"], 1);
}

/// A seller with every offer withdrawn and unfunded and the applied config
/// accepted by the miner, so that only probe claims compete for capacity.
fn without_offers(s: &Arc<Shared>) {
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    s.capacity_applied(1, s.sale_capacity(1));
}

/// T section 10.9: a new seller start never reuses the claim ID of an
/// earlier start, whose completed outcome a surviving miner may still keep.
#[test]
fn t10_9_claim_ids_of_separate_seller_starts_differ() {
    let first_id = || {
        let (s, _) = seller(0);
        without_offers(&s);
        s.update_status_from_read(s.begin_status_read().unwrap(), slots(4, 1))
            .unwrap();
        let first = claims(s.tick(NOW, 0));
        assert_eq!(first.len(), 1, "{first:?}");
        first[0]["probe_claim"]["id"].clone()
    };
    assert_ne!(first_id(), first_id());
}

/// T section 10.9, M P8: a first probe takes a provider permit only from
/// the provider's unpromised capacity; a live deal's only permit stays its own.
#[test]
fn t10_9_a_first_probe_does_not_take_a_live_deals_only_provider_permit() {
    let (s, _) = seller(1);
    for (i, model) in MODELS.into_iter().enumerate() {
        let offers = s.book_offers(model).unwrap();
        let mut offers = lock(&offers);
        let offer = offers.get_mut(profile_of(i)).unwrap();
        offer.funds = Some(0);
        offer.stored = None;
        offer.withdrawn_at_start = true;
    }
    let mut status = slots(2, 1);
    status["profiles"]
        .as_object_mut()
        .unwrap()
        .remove(SECOND_PROVIDER);
    status["profiles"][PROVIDER]["probe"]
        .as_object_mut()
        .unwrap()
        .remove("second");
    s.capacity_applied(1, s.sale_capacity(1));
    s.update_status_from_read(s.begin_status_read().unwrap(), status)
        .unwrap();
    let held = || s.reservations(&s.program()).providers[endpoint_host(PROVIDER)];
    assert_eq!(held(), 1);
    // The only claim is a group of the passed pair for a higher level, which
    // takes no slot of the host.
    for claim in claims(s.tick(NOW, 0)) {
        let claim = &claim["probe_claim"];
        assert!(claim["model"] == MODEL && claim["total"].as_u64() > Some(1));
    }
    assert_eq!(held(), 1);
}

/// T section 10.9, M P8: a provider whose probes keep failing does not
/// starve another ready provider; claims rotate after each fresh read.
#[test]
fn t10_9_a_failing_provider_does_not_starve_the_next_one() {
    let (s, _) = seller(0);
    without_offers(&s);
    let mut status = slots(1, 1);
    for (provider, model) in [(PROVIDER, MODEL), (SECOND_PROVIDER, MODELS[2])] {
        status["profiles"][provider]["models"] = json!([model]);
        status["profiles"][provider]["probe"] = Value::Null;
    }
    s.update_status_from_read(s.begin_status_read().unwrap(), status.clone())
        .unwrap();
    let mut selected = Vec::new();
    for round in 1..=4u8 {
        let now = NOW + 2 * u64::from(round);
        let first = claims(s.tick(now, 0));
        assert_eq!(first.len(), 1, "{round}: {first:?}");
        let claim = &first[0]["probe_claim"];
        let id = claim["id"].clone();
        let provider = claim["provider"].as_str().unwrap().to_owned();
        selected.push(provider.clone());
        status["profiles"][provider.as_str()]["probe"][claim["model"].as_str().unwrap()] = json!({
            "request_id":hex::encode([round;16]),"ok":false,"at":now * 1000 + u64::from(round)
        });
        s.update_status_from_read(s.begin_status_read().unwrap(), status.clone())
            .unwrap();
        s.claims_due();
        assert_eq!(claims(s.tick(now, 0)), first);
        s.probe_claim_answer(
            &first[0],
            &json!({"probe_claim":{"id":id,"done":true,"ok":false}}),
        );
        s.update_status_from_read(s.begin_status_read().unwrap(), status.clone())
            .unwrap();
    }
    assert!(
        selected.iter().any(|p| p == SECOND_PROVIDER),
        "{selected:?}"
    );
}

/// T section 10.9: the terminal answer of a claim keeps the event loop
/// reading the status, so a quiet seller sees the group's public result.
#[test]
fn t10_9_a_terminal_claim_answer_asks_for_a_fresh_status_read() {
    let (s, _) = seller(0);
    without_offers(&s);
    let mut c = config();
    c["models"][MODEL][PROVIDER]["deals"] = json!(2);
    s.configure(&serde_json::to_vec(&c).unwrap()).unwrap();
    s.capacity_applied(2, s.sale_capacity(2));
    let mut status = slots(4, 1);
    status["profiles"][PROVIDER]["probe"][MODEL]["at"] = json!(NOW * 1000);
    s.update_status_from_read(s.begin_status_read().unwrap(), status)
        .unwrap();
    let higher = claims(s.tick(NOW, 0));
    assert_eq!(higher.len(), 1);
    assert_eq!(higher[0]["probe_claim"]["total"], 2);
    let id = higher[0]["probe_claim"]["id"].clone();
    s.probe_claim_answer(
        &higher[0],
        &json!({"probe_claim":{"id":id,"done":true,"ok":false}}),
    );
    assert!(s.probing());
}

/// P3, T section 10.9: a model that a probe group found gone stays so until a group passes; a
/// provider that only fails says nothing about it.
#[test]
fn p3_a_dropped_model_is_back_once_its_probe_passes() {
    let (s, _) = seller(0);
    s.program().registration.take();
    without_offers(&s);
    let mut status = slots(4, 1);
    status["profiles"][PROVIDER]["models"] = json!([MODEL]);
    status["profiles"][SECOND_PROVIDER]["ready"] = json!(false);
    let mut dropped = Vec::new();
    for (n, end) in ["fails", "gone", "fails", "ok"].iter().enumerate() {
        status["profiles"][PROVIDER]["probe"][MODEL] = json!({"ok":false,
            "request_id":hex::encode([n as u8; 16]),"at":(NOW + 1) * 1000});
        let read = s.begin_status_read().unwrap();
        s.update_status_from_read(read, status.clone()).unwrap();
        let claim = claims(s.tick(NOW, 0)).remove(0);
        let mut reply = json!({"id":claim["probe_claim"]["id"],"done":true,"ok":false});
        reply[*end] = json!(true);
        s.probe_claim_answer(&claim, &json!({"probe_claim":reply}));
        dropped.push(s.program().dropped(PROVIDER, MODEL));
    }
    assert_eq!(dropped, [false, true, true, false]);
}

/// P3, P8: without a free slot a pair that is not qualified runs one probe in the slot of its own
/// deal, once that deal runs no request; a failing pair without a deal does not hold it back. The
/// slot goes back at each end of the probe, and the deal is served, or closed with a gone model.
#[test]
fn p8_an_unqualified_pair_probes_in_the_slot_of_its_own_idle_deal() {
    // The deal holds the last slot of the machine, then the one of its provider.
    for (machine, limit) in [(1, 4), (4, 1)] {
        let (s, _) = seller(1);
        without_offers(&s);
        let mut status = slots(machine, limit);
        let profiles = status["profiles"].as_object_mut().unwrap();
        profiles.remove(SECOND_PROVIDER);
        let mut show = |probe: Value| {
            let older = json!({"ok":false,"request_id":hex::encode([1; 16]),"at":1});
            status["profiles"][PROVIDER]["probe"] = json!({MODEL:probe,(MODELS[1]):older});
            let read = s.begin_status_read().unwrap();
            s.update_status_from_read(read, status.clone()).unwrap();
        };
        let group =
            |n: u8, ok: bool| json!({"ok":ok,"request_id":hex::encode([n; 16]),"at":NOW * 1000});
        let admit = |n| {
            let admitted = s.admit(request(0, n, MODEL), NOW, 0);
            admitted.map_err(|e| (e.status, e.code))
        };
        let probes = || claims(s.tick(NOW + 2, 0));
        let ends = |claim: &Value, end: &str| {
            let mut reply = json!({"id":claim["probe_claim"]["id"],"done":true,"ok":false});
            reply[end] = json!(true);
            s.probe_claim_answer(claim, &json!({"probe_claim":reply}));
        };
        let held = || s.reservations(&s.program()).total;

        let running = admit(1).unwrap();
        show(Value::Null);
        assert!(probes().is_empty(), "a request runs in the slot");
        s.delivered(&running);
        for (n, end) in [(2, "deferred"), (3, "failed")] {
            let claim = probes().remove(0);
            let probe = &claim["probe_claim"];
            assert_eq!((&probe["model"], held()), (&json!(MODEL), 1));
            assert_eq!((&probe["total"], &probe["slots"]), (&json!(1), &json!(1)));
            assert!(probes().is_empty(), "one probe");
            assert_eq!(admit(n).err(), Some((429, "busy")));
            ends(&claim, end);
            s.delivered(&admit(n).unwrap());
            show(Value::Null);
        }
        show(group(2, false));
        assert_eq!(admit(4).err(), Some((503, "not_ready")));
        ends(&probes().remove(0), "ok");
        show(group(3, true));
        s.delivered(&admit(4).unwrap());
        show(Value::Null);
        let deal = s.deal(&stream(0)).unwrap();
        assert!(!s.program().removed(&deal));
        ends(&probes().remove(0), "gone");
        assert!(s.program().removed(&deal));
        assert_eq!(held(), 1);
    }
}

/// P8: a probe takes the slot of one of two deals of its pair, and the other deal is served. A deal
/// that ends meanwhile leaves its slot to the probe until the outcome.
#[test]
fn p8_a_probe_takes_the_slot_of_one_of_two_deals_of_its_pair() {
    let (s, _) = seller(5);
    without_offers(&s);
    let mut status = slots(5, 3);
    status["profiles"][PROVIDER]["probe"][MODEL] = Value::Null;
    let read = s.begin_status_read().unwrap();
    s.update_status_from_read(read, status).unwrap();
    let held = || s.reservations(&s.program()).total;
    let admit = |i, n| s.admit(request(i, n, MODEL), NOW, 0);
    let running = admit(0, 1).unwrap();
    let claim = claims(s.tick(NOW, 0)).remove(0);
    assert_eq!(held(), 5);
    let busy = admit(4, 1).err().unwrap();
    assert_eq!((busy.status, busy.code), (429, "busy"));
    s.delivered(&running);
    admit(0, 2).unwrap();
    let closing = json!({"requested_at":NOW + 1200});
    s.observe(event(stream(4), "tee.stream.closing", closing))
        .unwrap();
    assert_eq!(held(), 5);
    let reply = json!({"id":claim["probe_claim"]["id"],"done":true,"ok":true});
    s.probe_claim_answer(&claim, &json!({"probe_claim":reply}));
    assert_eq!(held(), 4);
}

/// P8, T section 10.9: a seller program that starts while the probe of an earlier start still runs
/// in the only slot, which its deal holds, starts no second one. Once the status shows the end, the
/// deal is served, or its slot takes the next probe.
#[test]
fn p8_a_start_during_a_probe_in_the_slot_of_a_deal_waits_for_its_end() {
    for passed in [true, false] {
        let (s, _) = seller(1);
        without_offers(&s);
        s.program().probes_reconciled = false;
        let mut status = slots(1, 1);
        let profiles = status["profiles"].as_object_mut().unwrap();
        profiles.remove(SECOND_PROVIDER);
        let mut show = |probe: Value| {
            status["profiles"][PROVIDER]["probe"] = json!({ MODEL: probe });
            let read = s.begin_status_read().unwrap();
            s.update_status_from_read(read, status.clone()).unwrap();
        };
        let probes = || claims(s.tick(NOW + 2, 0));
        let admit = |n| {
            let admitted = s.admit(request(0, n, MODEL), NOW, 0);
            admitted.map_err(|e| (e.status, e.code))
        };
        show(json!({"ok":false,"request_id":null,"at":null}));
        assert!(probes().is_empty(), "the earlier probe runs");
        show(json!({"ok":passed,"request_id":hex::encode([2;16]),"at":NOW * 1000}));
        if passed {
            admit(1).unwrap();
            continue;
        }
        assert_eq!(admit(1).err(), Some((503, "not_ready")));
        let claim = probes().remove(0);
        let probe = &claim["probe_claim"];
        assert_eq!((&probe["total"], &probe["slots"]), (&json!(1), &json!(1)));
        let reply = json!({"id":probe["id"],"done":true,"ok":true});
        s.probe_claim_answer(&claim, &json!({"probe_claim":reply}));
        show(json!({"ok":true,"request_id":hex::encode([3;16]),"at":NOW * 1000}));
        admit(1).unwrap();
    }
}

/// T section 10.9: a provider refuses for a while after a trial above what it bears. The recovery
/// takes several probes, and its pass starts no second trial.
#[test]
fn t10_9_a_failed_trial_is_not_claimed_again_after_a_slow_recovery() {
    let (s, _) = seller(0);
    // Without a registration no offer holds the place of the provider.
    s.program().registration.take();
    without_offers(&s);
    let mut status = slots(4, 1);
    status["profiles"][PROVIDER]["models"] = json!([MODEL]);
    status["profiles"][SECOND_PROVIDER]["ready"] = json!(false);
    s.update_status(status.clone()).unwrap();
    let mut totals = Vec::new();
    for _ in 0..12 {
        for claim in claims(s.tick(NOW, 0)) {
            let claimed = &claim["probe_claim"];
            totals.push(claimed["total"].as_u64().unwrap());
            let ok = totals.len() == 4;
            status["profiles"][PROVIDER]["probe"][MODEL] = json!({"ok":ok,
                "request_id":hex::encode([totals.len() as u8; 16]),"at":(NOW + 1) * 1000});
            s.probe_claim_answer(
                &claim,
                &json!({"probe_claim":{"id":claimed["id"],"done":true,"ok":ok}}),
            );
        }
        let read = s.begin_status_read().unwrap();
        s.update_status_from_read(read, status.clone()).unwrap();
    }
    assert!(totals[0] > 1 && totals[1..] == [1, 1, 1], "{totals:?}");
}

#[test]
fn invoice_keep_is_outside_admission_even_after_many_small_payments() {
    let (s, _) = seller(1);
    let deal = s.deal(&stream(0)).unwrap();
    let floor = tee_market_api::economics::invoice_keep();
    let mut balance = floor;
    let free = || s.free_money(deal.rates.get().unwrap(), false, &deal.state());
    for n in 1..=400 {
        s.stream_balance(&stream(0), Some(balance));
        assert_eq!(free(), balance - floor);
        if free() < COST {
            let refused = s.admit(request(0, n, MODEL), NOW, 0).unwrap_err();
            assert_eq!((refused.status, refused.code), (402, "not_covered"));
            let added = 2 * COST - free();
            s.observe(event(
                stream(0),
                "tee.stream.funded",
                json!({"amount":added.to_string()}),
            ))
            .unwrap();
            balance += added;
            s.stream_balance(&stream(0), Some(balance));
        }
        let admitted = s.admit(request(0, n, MODEL), NOW, 0).unwrap();
        assert_eq!(free(), balance - floor - COST);
        let calls = s
            .finish(&admitted, Some(certificate_of(0, n, 1)), true, None)
            .unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].method, "invoice");
        s.observe(event(
            book_of(0),
            "tee.request.closed",
            closed(stream(0), n, 1, paid(n)),
        ))
        .unwrap();
        balance -= u128::from(paid(n)) + 1 + REPORT + PAYOUT;
        assert!(balance >= floor);
        s.stream_balance(&stream(0), Some(balance));
        assert_eq!(free(), balance - floor);
    }
    // Even after days without a request the first fresh read excludes the floor.
    for days in [1, 3, 10] {
        s.stream_balance(&stream(0), Some(floor + days));
        assert_eq!(
            s.free_money(deal.rates.get().unwrap(), false, &deal.state()),
            days
        );
    }
    s.stream_balance(&stream(0), Some(floor - 1));
    assert_eq!(
        s.free_money(deal.rates.get().unwrap(), false, &deal.state()),
        0
    );
}

#[test]
fn published_buyer_and_cheap_hour_are_served() {
    for balance in [6_311_585, 6_393_905, 7_875_845, 999_999_999, 1_000_000_206] {
        let (s, _) = seller(1);
        s.stream_balance(&stream(0), Some(keep() + balance));
        s.admit(request(0, 1, MODEL), NOW, 0).unwrap();
    }
    // A minute between invoices. Each read includes the preceding work and native rent.
    let (s, _) = seller(1);
    for minute in 0..=60u64 {
        let balance = keep() + 1_000_482_380 - u128::from(minute) * (736 * 60 + 24_000);
        s.stream_balance(&stream(0), Some(balance));
        let n = minute + 1;
        let now = NOW + minute * 60;
        s.check_clock(now * 1000, &at(now * 1000)).unwrap();
        let admitted = s.admit(request(0, n, MODEL), now, 0).unwrap();
        s.finish(&admitted, Some(certificate_of(0, n, 1)), true, None)
            .unwrap();
        let settled = closed(stream(0), n, 1, paid(n));
        s.observe(Event {
            block_time: now,
            ..event(book_of(0), "tee.request.closed", settled)
        })
        .unwrap();
    }
    let (s, _) = seller(1);
    let stream = stream(0);

    let deal = s.deal(&stream).unwrap();
    let silent = deal.state().last_message + SELLER_SILENCE_S;
    let ends = |at| {
        let close = |a: &Action| matches!(a, Action::Wallet(call) if call.to == stream && call.method == "close");
        s.tick(at, 0).iter().any(close)
    };
    s.stream_balance(&stream, Some(7_875_845));
    assert!(!ends(NOW));
    s.program().newest_block_ms = Some((silent + 1) * 1000);
    assert!(ends(silent + 1));
    assert!(!ends(silent + 1));
}

#[test]
fn an_old_admission_keeps_its_money_across_two_equal_reads() {
    let (s, _) = seller(3);
    let deal = s.deal(&stream(0)).unwrap();
    let free = || s.free_money(deal.rates.get().unwrap(), false, &deal.state());
    let read = keep() + 2 * COST;
    s.stream_balance(&stream(0), Some(read));
    assert_eq!(free(), 2 * COST);
    let first = s.admit(request(0, 1, MODEL), NOW, 0).unwrap();
    assert_eq!(first.cost, COST);
    for _ in 0..2 {
        s.stream_balance(&stream(0), Some(read));
        assert_eq!(free(), COST);
    }
    let second = s.admit(request(0, 2, MODEL), NOW, 0).unwrap();
    assert_eq!(second.cost, COST);
    assert_eq!(free(), 0);
    let denied = s.admit(request(0, 3, MODEL), NOW, 0).unwrap_err();
    assert_eq!(denied.code, "not_covered");
    assert_eq!(denied.status, 402);
}

/// T 10.9: the pause after the failed groups of these tests, of which none cost money, is over.
const FAILED_MS: u64 = (NOW - 60) * 1000;
fn recovery_seller() -> Arc<Shared> {
    let (s, _) = seller(0);
    without_offers(&s);
    for pairs in s.program().config.as_mut().unwrap().models.values_mut() {
        for pair in pairs.values_mut() {
            pair.deals = 1;
        }
    }
    s
}

#[test]
fn model_recovery_preserves_offers() {
    let s = recovery_seller();
    let mut status = slots(50, 25);
    status["profiles"][PROVIDER]["probe"][MODEL] =
        json!({"ok":false,"at":FAILED_MS,"request_id":hex::encode([8;16])});
    s.update_status(status.clone()).unwrap();
    let actions = s.tick(NOW, 0);
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::SignOffer {model, ..} if model == "second")));
    assert!(!actions
        .iter()
        .any(|a| matches!(a, Action::SignOffer {model, ..} if model == MODEL)));
    let claim = claims(actions).remove(0);
    assert_eq!(claim["probe_claim"]["model"], MODEL);
    assert_eq!(claim["probe_claim"]["total"], 1);
    assert_eq!(claim["probe_claim"]["slots"], 1);
    let id = &claim["probe_claim"]["id"];
    s.probe_claim_answer(
        &claim,
        &json!({"probe_claim":{"id":id,"done":true,"ok":true}}),
    );
    status["profiles"][PROVIDER]["probe"][MODEL] =
        json!({"ok":true,"at":NOW * 1000+1,"request_id":hex::encode([9;16])});
    s.update_status_from_read(s.begin_status_read().unwrap(), status)
        .unwrap();
    assert!(s
        .tick(NOW, 1)
        .iter()
        .any(|a| matches!(a, Action::SignOffer {model, ..} if model == MODEL)));
}

#[test]
fn model_recovery_leaves_room_for_growth() {
    let s = recovery_seller();
    s.program().registration.take();
    let mut status = slots(50, 1);
    status["profiles"][SECOND_PROVIDER]["ready"] = json!(false);
    for n in 0..2 {
        status["profiles"][PROVIDER]["probe"][MODEL] =
            json!({"ok":false,"at":FAILED_MS+n,"request_id":format!("{n:032x}")});
        let read = s.begin_status_read().unwrap();
        s.update_status_from_read(read, status.clone()).unwrap();
        let mut selected = claims(s.tick(NOW, n));
        assert_eq!(selected.len(), 1, "{n}");
        let claim = selected.remove(0);
        let body = &claim["probe_claim"];
        if n == 0 {
            assert_eq!(body["model"], "second");
            assert!(body["total"].as_u64().unwrap() > 1);
        } else {
            assert_eq!(body["model"], MODEL);
            assert_eq!(body["total"], 1);
        }
        s.probe_claim_answer(
            &claim,
            &json!({"probe_claim":{"id":body["id"],"done":true,"ok":false}}),
        );
    }
}

/// T 10.9: after a start, a model that always fails does not keep the provider from its higher
/// trial, whichever of the two is claimed first; the failed pair is asked again all the same.
#[test]
fn a_model_that_always_fails_does_not_stop_growth() {
    for (failing, passing) in [(MODEL, "second"), ("second", MODEL)] {
        let s = recovery_seller();
        s.program().registration.take();
        let mut status = slots(50, 1);
        status["profiles"][SECOND_PROVIDER]["ready"] = json!(false);
        status["profiles"][PROVIDER]["probe"] = Value::Null;
        let mut seen = Vec::new();
        for n in 0..8 {
            let read = s.begin_status_read().unwrap();
            s.update_status_from_read(read, status.clone()).unwrap();
            for claim in claims(s.tick(NOW, n)) {
                let body = &claim["probe_claim"];
                let model = body["model"].as_str().unwrap().to_owned();
                let (total, ok) = (body["total"].as_u64().unwrap(), model == passing);
                status["profiles"][PROVIDER]["probe"][&model] =
                    json!({"ok":ok,"at":FAILED_MS + n,"request_id":format!("{:032x}", n + 1)});
                if ok && total > 1 {
                    status["profiles"][PROVIDER]["slots"] =
                        json!({"max":total,"busy":0,"free":total});
                }
                s.probe_claim_answer(
                    &claim,
                    &json!({"probe_claim":{"id":body["id"],"done":true,"ok":ok}}),
                );
                seen.push((model, total));
            }
        }
        let trials = seen.iter().filter(|(_, total)| *total > 1).count();
        assert_eq!(trials, 1, "{seen:?}");
        let repeats = seen.iter().filter(|(model, _)| model == failing).count();
        assert!(repeats > 1, "{seen:?}");
    }
}

/// P10: an open deal keeps its closed numbers only inside the window of
/// 1,024, and of a chain that serves each event once the ids of the last two
/// updates are kept, in which an event counts once.
#[test]
fn p10_what_is_settled_leaves_the_memory() {
    let (s, _) = seller(1);
    let deal = s.deal(&stream(0)).unwrap();
    let funded = || deal.state().funding_count;
    for n in 1..=3 * REQUEST_WINDOW {
        s.seen_turn();
        s.observe(event(
            book_of(0),
            "tee.request.closed",
            closed(stream(0), n, 1, 0),
        ))
        .unwrap();
        let before = funded();
        let funding = event(stream(0), "tee.stream.funded", json!({"amount":"1"}));
        s.observe(funding.clone()).unwrap();
        s.observe(funding.clone()).unwrap();
        s.seen_turn();
        s.observe(funding).unwrap();
        assert_eq!(funded(), before + 1);
    }
    let state = deal.state();
    assert_eq!(state.closed.len() as u64, REQUEST_WINDOW);
    assert!(state.closed_for(1));
    let seen = s.seen();
    assert!(seen.now.len() + seen.before.len() <= 2);
}
