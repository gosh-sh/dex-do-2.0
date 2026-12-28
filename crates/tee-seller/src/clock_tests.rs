//! P13: the seller program sets the guest clock to the newest block's time
//! at its first chain read and at every later read whose newest block is
//! later than the guest clock, and never sets it back; until its first chain
//! read it sends nothing and admits no request (market P8, P10, P13, P14).
//! All events are explicit local test doubles, never market contracts.
use super::{support::*, *};

const NOW_MS: u64 = NOW * 1000;

/// A guest clock that stands still between the reads of these tests, with
/// its monotonic clock `mono`; with `fail` every set fails.
#[derive(Default)]
pub(super) struct TestClock {
    pub(super) ms: AtomicU64,
    pub(super) mono: AtomicU64,
    fail: AtomicBool,
}
impl GuestClock for TestClock {
    fn now_ms(&self) -> u64 {
        self.ms.load(SeqCst)
    }
    fn monotonic_ms(&self) -> u64 {
        self.mono.load(SeqCst)
    }
    fn set_ms(&self, ms: u64) -> bool {
        !self.fail.load(SeqCst) && {
            self.ms.store(ms, SeqCst);
            true
        }
    }
}

/// A chain read with the guest clock at `guest_ms` when the answer arrives
/// and the newest block at `block_ms`; `clock` is the guest clock the read
/// sets.
fn read(s: &Seller, clock: &TestClock, guest_ms: u64, block_ms: u64) -> Result<(), SellerError> {
    clock.ms.store(guest_ms, SeqCst);
    s.0.check_clock(block_ms, clock)
}
/// The guest time in milliseconds that the last chain read left.
fn guest(s: &Seller) -> u64 {
    s.0.program().guest_ms
}
/// A guest clock whose every set fails, so a read that sets it fails.
pub(super) fn refusing() -> TestClock {
    let clock = TestClock::default();
    clock.fail.store(true, SeqCst);
    clock
}

pub(super) fn event(s: &mut Seller, source: [u8; 64], name: &str, data: Value) {
    static ID: AtomicU64 = AtomicU64::new(1);
    s.observe(Event {
        id: [b"clock".as_slice(), &ID.fetch_add(1, SeqCst).to_be_bytes()].concat(),
        source,
        name: name.into(),
        data,
        block_time: NOW,
    })
    .unwrap();
}
pub(super) fn wallets(s: &mut Seller) -> Vec<WalletCall> {
    s.tick()
        .into_iter()
        .filter_map(|action| match action {
            Action::Wallet(call) => Some(call),
            _ => None,
        })
        .collect()
}
/// The parameters, config, status, registration, book and one funded deal
/// with its handover, read before any chain read sets the guest clock.
pub(super) fn market_state(s: &mut Seller) {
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
    s.update_status(status(256, 4, true)).unwrap();
    event(
        s,
        SELLER_WALLET,
        "tee.registration",
        registration(NOW, NOW + 86400),
    );
    event(
        s,
        BOOK,
        "tee.book.created",
        json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0}),
    );
    event(s, BOOK, "tee.stream.deployed", deployed(STREAM));
    event(s, STREAM, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(STREAM, Some(keep() + 1000));
    event(s, STREAM, "tee.stream.handover", handover());
    withdrawn(s, BOOK);
}
/// A seller whose first chain read set the guest clock to `NOW`, with one
/// funded deal and its model offered.
pub(super) fn ready() -> Seller {
    let mut s = test_seller();
    read(&s, &TestClock::default(), NOW_MS, NOW_MS).unwrap();
    market_state(&mut s);
    for action in s.tick() {
        if let Action::SignOffer { model, .. } = action {
            s.signed_offer(
                &model,
                json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
            )
            .unwrap();
        }
    }
    let sell = wallets(&mut s)
        .into_iter()
        .find(|call| call.method == "sell")
        .unwrap();
    s.flight_sent(&sell, NOW * 1000);
    event(&mut s, BOOK, "tee.offer.stored", stored_offer(&sell));
    s
}
/// The state of `ready` with `deals` of the model in `config`, and the money
/// of its first `sell`, if any goes out.
fn offered_with_deals(deals: u32) -> (Seller, Option<u128>) {
    let mut s = test_seller();
    read(&s, &TestClock::default(), NOW_MS, NOW_MS).unwrap();
    market_state(&mut s);
    let mut limited = config();
    limited["models"][MODEL][PROVIDER]["deals"] = json!(deals);
    s.configure(&serde_json::to_vec(&limited).unwrap()).unwrap();
    let value = sell_value(&mut s);
    (s, value)
}
fn sell_value(s: &mut Seller) -> Option<u128> {
    for action in s.tick() {
        if let Action::SignOffer { model, .. } = action {
            s.signed_offer(
                &model,
                json!({"signed_at":NOW,"offer_sig":hex::encode([0x61;64])}),
            )
            .unwrap();
        }
    }
    wallets(s)
        .into_iter()
        .find(|call| call.method == "sell")
        .map(|call| call.value)
}

/// P2, P8: a model has a free slot only while fewer of its deals are open
/// than its `deals`, and its offer funds no more deals than that.
#[test]
fn p8_a_model_offers_and_funds_no_more_than_its_deals_less_its_open_deals() {
    // The profile has four free slots and one deal of the model is open.
    let (_, four) = offered_with_deals(10_000);
    let (_, one) = offered_with_deals(2);
    // Each `sell` carries `offer_rent` besides its funds (P8, B2).
    let fee = one.expect("one free slot is offered") - OFFER_RENT;
    assert!(fee > 0);
    assert_eq!(four, Some(OFFER_RENT + 4 * fee));
    // `deals` is reached: no offer, until the open deal is closing.
    let (mut s, none) = offered_with_deals(1);
    assert_eq!(none, None);
    event(
        &mut s,
        STREAM,
        "tee.stream.closing",
        json!({"ends_at":NOW + 1200}),
    );
    assert_eq!(sell_value(&mut s), Some(OFFER_RENT + fee));
}
/// P2: `deals` 0 is an accepted config that asks for no new sale.
#[test]
fn p2_zero_deals_is_accepted_and_offers_nothing() {
    let (_, none) = offered_with_deals(0);
    assert_eq!(none, None);
}
/// T §9.1, P8: the observation names the applied sequence, each pair's
/// requested `deals` and its actual counts: the live deal and the standing
/// slots are reserved, the stored slots offered, the running requests
/// active. Each change goes to the miner, and `null` once the view is stale.
#[test]
fn t9_1_sale_capacity_reports_the_actual_p8_counts_and_each_change() {
    let mut s = ready();
    let requested = config()["models"][MODEL][PROVIDER]["deals"].clone();
    let observation = s.0.sale_capacity(5);
    assert_eq!(observation["sale_capacity"]["config_seq"], 5);
    assert_eq!(
        observation["sale_capacity"]["models"][MODEL][PROVIDER],
        json!({"requested":requested,"reserved":5,"offered":4,"active":0})
    );
    let sent = |actions: Vec<Action>| {
        actions
            .into_iter()
            .filter_map(|action| match action {
                Action::SaleCapacity { body } => Some(body),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    s.0.capacity_applied(5, observation);
    assert!(sent(s.tick()).is_empty(), "no change, nothing is sent");
    s.admit(request(1)).unwrap();
    let changed = sent(s.tick());
    assert_eq!(
        changed[0]["sale_capacity"]["models"][MODEL][PROVIDER],
        json!({"requested":requested,"reserved":5,"offered":4,"active":1})
    );
    assert!(sent(s.tick()).is_empty());
    // The event view is too stale for P8: the allocation is unavailable.
    s.set_monotonic_ms(u64::MAX / 2);
    assert_eq!(
        sent(s.tick()),
        [json!({ "sale_capacity": null,"sale_seq":5,"sale_blocked":{MODEL:"stale"} })]
    );
}
/// P8: a deal accepted before its pair's sale demand fell to zero is kept,
/// served and still reserved.
#[test]
fn p8_an_accepted_deal_is_kept_when_the_sale_demand_falls_to_zero() {
    let mut s = ready();
    let mut none = config();
    none["models"][MODEL][PROVIDER]["deals"] = json!(0);
    s.configure(&serde_json::to_vec(&none).unwrap()).unwrap();
    assert!(!closes(&s.tick(), STREAM));
    s.admit(request(1)).unwrap();
    assert_eq!(
        s.0.sale_capacity(6)["sale_capacity"]["models"][MODEL][PROVIDER],
        json!({"requested":0,"reserved":5,"offered":4,"active":1})
    );
}
/// P8, P10: a request while another of the same deal runs is admitted only
/// from a slot that no reservation holds; otherwise `429 busy`, and its
/// number stays free.
#[test]
fn p10_a_second_request_of_a_deal_needs_a_genuinely_unpromised_slot() {
    let mut s = ready();
    // The live deal and the four standing slots hold all 5 of the profile.
    let mut full = status(256, 4, true);
    full["profiles"][PROVIDER]["slots"] = json!({"max":5,"busy":1,"free":4});
    s.update_status(full).unwrap();
    s.admit(request(1)).unwrap();
    let busy = s.admit(request(2)).unwrap_err();
    assert_eq!((busy.status, busy.code), (429, "busy"));
    // A sixth qualified slot of the profile is unpromised: one more runs.
    let mut wider = status(256, 4, true);
    wider["profiles"][PROVIDER]["slots"] = json!({"max":6,"busy":2,"free":4});
    s.update_status(wider).unwrap();
    s.admit(request(2)).unwrap();
    let busy = s.admit(request(3)).unwrap_err();
    assert_eq!((busy.status, busy.code), (429, "busy"));
}
/// T §10.6, P10: one funded slot authorizes one simultaneous request. A
/// request whose answer is fully delivered no longer runs, so the next request
/// of the deal right after that delivery takes the funded slot, even before
/// the first one's receipt is read; a third one is again busy.
#[test]
fn p10_the_next_request_right_after_a_delivered_answer_is_not_busy() {
    let mut s = ready();
    // The live deal and the four standing slots hold all 5 of the profile.
    let mut full = status(256, 4, true);
    full["profiles"][PROVIDER]["slots"] = json!({"max":5,"busy":1,"free":4});
    s.update_status(full).unwrap();
    let first = s.admit(request(1)).unwrap();
    s.0.delivered(&first);
    s.admit(request(2)).unwrap();
    let busy = s.admit(request(3)).unwrap_err();
    assert_eq!((busy.status, busy.code), (429, "busy"));
}
pub(super) fn request(n: u64) -> BuyerRequest {
    BuyerRequest {
        deal: hex::encode(STREAM),
        n: n.to_string(),
        sig: signature(STREAM),
        body: br#"{"model":"canonical","messages":[],"stream":true}"#.to_vec(),
    }
}
fn not_ready(error: SellerError) {
    assert_eq!((error.status, error.code), (503, "not_ready"));
}

#[test]
fn p13_the_first_read_sets_the_guest_clock_whether_it_was_behind_or_ahead() {
    for guest_ms in [NOW_MS - 5000, NOW_MS + 5000] {
        let s = test_seller();
        let clock = TestClock::default();
        read(&s, &clock, guest_ms, NOW_MS).unwrap();
        assert_eq!(guest(&s), NOW_MS);
        assert_eq!(clock.now_ms(), NOW_MS);
        assert!(s.0.clock_set.load(SeqCst));
    }
}

#[test]
fn p13_a_later_block_ahead_of_the_guest_clock_moves_it_forward() {
    let s = test_seller();
    let clock = TestClock::default();
    read(&s, &clock, NOW_MS, NOW_MS).unwrap();
    read(&s, &clock, NOW_MS + 1000, NOW_MS + 3000).unwrap();
    assert_eq!(guest(&s), NOW_MS + 3000);
    assert_eq!(clock.now_ms(), NOW_MS + 3000);
}

#[test]
fn p13_a_later_read_whose_block_is_not_later_than_the_guest_clock_leaves_it() {
    let s = test_seller();
    read(&s, &TestClock::default(), NOW_MS, NOW_MS).unwrap();
    // A clock that refuses every set: these reads set nothing, so they pass.
    let clock = refusing();
    read(&s, &clock, NOW_MS + 2000, NOW_MS + 2000).unwrap();
    assert_eq!(guest(&s), NOW_MS + 2000);
    read(&s, &clock, NOW_MS + 3000, NOW_MS + 1500).unwrap();
    assert_eq!(guest(&s), NOW_MS + 3000);
    assert!(s.0.clock_set.load(SeqCst));
}

#[test]
fn p13_a_lagging_node_with_older_or_slower_blocks_never_sets_the_guest_clock_back() {
    let s = test_seller();
    read(&s, &TestClock::default(), NOW_MS, NOW_MS + 10_000).unwrap();
    // The guest clock runs on from `NOW + 10 s`; a lagging node shows an
    // older block, then blocks that advance more slowly than the clock.
    let clock = refusing();
    for (at_ms, block_ms) in [(1000, 5000), (2000, 9000), (4000, 10_500), (8000, 12_000)] {
        read(&s, &clock, NOW_MS + 10_000 + at_ms, NOW_MS + block_ms).unwrap();
        assert_eq!(guest(&s), NOW_MS + 10_000 + at_ms);
    }
}

#[test]
fn p13_a_chain_outage_keeps_the_guest_clock_running() {
    let mut s = ready();
    // No chain read answers for 400 s; the guest clock runs on and stays
    // set, and the view's lag runs on the monotonic clock: the handed-over
    // deal (closing time 1,200 s) is served for 300 s of lag (P10), and no
    // offer is withdrawn while the lag leaves a new deal its whole service
    // (P8).
    assert!(s.0.admit(request(1), NOW + 5, 5000).is_ok());
    assert!(!s
        .0
        .tick(NOW + 5, 5000)
        .iter()
        .any(|a| matches!(a, Action::Wallet(c) if c.method == "withdraw")));
    for (n, at_ms) in [(2, 300_001), (3, 400_000)] {
        not_ready(
            s.0.admit(request(n), NOW + at_ms / 1000, at_ms)
                .unwrap_err(),
        );
    }
    assert!(s.0.clock_set.load(SeqCst));
    // The next chain read, after the outage, admits again.
    let clock = TestClock::default();
    clock.mono.store(400_000, SeqCst);
    read(&s, &clock, NOW_MS + 400_000, NOW_MS + 399_000).unwrap();
    assert!(s.0.admit(request(4), NOW + 400, 400_000).is_ok());
    // M P8: current evidence, so the version past its signed expiry is not
    // withdrawn as unproven; the outage alone withdraws nothing.
    probed(&s, 399_000);
    assert!(!s
        .0
        .tick(NOW + 400, 400_000)
        .iter()
        .any(|a| matches!(a, Action::Wallet(c) if c.method == "withdraw" && c.to == BOOK)));
    let _ = wallets(&mut s);
}

/// P10: a request of a handed-over deal is admitted while the view's lag on
/// the monotonic clock is at most the deal's closing time less the 600 s
/// inference request limit and the 300 s delivery margin; a closing time of
/// at most 900 s leaves no lag. The guest clock does not count.
#[test]
fn p10_a_handed_over_deal_is_served_while_the_lag_is_at_most_its_closing_time_less_900_s() {
    let mut s = ready();
    // The last fresh read at monotonic 0; `STREAM` closes in 1,200 s.
    assert!(s.0.admit(request(1), NOW + 3600, 11_000).is_ok());
    assert!(s.0.admit(request(2), NOW, 300_000).is_ok());
    not_ready(s.0.admit(request(3), NOW, 300_001).unwrap_err());
    for (address, closing_s) in [
        (stream_address(BOOK, 0x94), 900),
        (stream_address(BOOK, 0x95), 800),
    ] {
        let mut fields = deal_fields(address);
        fields["closing_s"] = json!(closing_s);
        event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
        event(&mut s, address, "tee.stream.funded", json!({"amount":1000}));
        s.stream_balance(address, Some(keep() + 1000));
        event(&mut s, address, "tee.stream.handover", handover());
        let request = |n: u64| BuyerRequest {
            deal: hex::encode(address),
            sig: signature(address),
            ..request(n)
        };
        assert!(s.0.admit(request(1), NOW, 0).is_ok());
        not_ready(s.0.admit(request(2), NOW, 1).unwrap_err());
    }
}

/// P10: only an event view read that brings a block newer than every block
/// of its earlier reads restarts the lag: a lagging node's older or equal
/// blocks and a request-path read do not.
#[test]
fn p10_only_a_view_read_with_a_newer_block_restarts_the_lag() {
    let s = ready();
    let clock = refusing();
    for (mono, block_ms) in [(200_000, NOW_MS - 1000), (300_001, NOW_MS)] {
        clock.mono.store(mono, SeqCst);
        read(&s, &clock, NOW_MS + mono, block_ms).unwrap();
    }
    s.0.apply_read(NOW_MS + 5000, Vec::new(), &clock).unwrap();
    not_ready(s.0.admit(request(1), NOW + 300, 300_001).unwrap_err());
    clock.mono.store(300_002, SeqCst);
    read(&s, &clock, NOW_MS + 300_002, NOW_MS + 5001).unwrap();
    assert!(s.0.admit(request(1), NOW + 300, 300_002).is_ok());
}

/// P10: a view read with a newer block restarts the lag even when its
/// setting of the guest clock fails; a later setting by a lagging node's
/// older block does not restart it again.
#[test]
fn p10_a_view_read_with_a_newer_block_restarts_the_lag_even_when_its_setting_fails() {
    let s = ready();
    let failing = refusing();
    failing.mono.store(100_000, SeqCst);
    not_ready(read(&s, &failing, NOW_MS + 1000, NOW_MS + 5000).unwrap_err());
    let clock = TestClock::default();
    clock.mono.store(200_000, SeqCst);
    read(&s, &clock, NOW_MS + 1000, NOW_MS + 3000).unwrap();
    not_ready(s.0.admit(request(1), NOW + 300, 400_001).unwrap_err());
    assert!(s.0.admit(request(1), NOW + 300, 400_000).is_ok());
}

/// P10: the lag restarts at an event view read that brings a block
/// newer than every block of the view's earlier reads; a request-path read
/// with a newer block in between does not raise that bar.
#[test]
fn p10_a_request_path_read_does_not_raise_the_newest_block_of_the_view() {
    let s = ready();
    let clock = TestClock::default();
    clock.ms.store(NOW_MS + 100, SeqCst);
    s.0.apply_read(NOW_MS + 5000, Vec::new(), &clock).unwrap();
    // Newer than the view's earlier block (NOW), older than the request-path one.
    clock.mono.store(300_001, SeqCst);
    read(&s, &clock, NOW_MS + 300_001, NOW_MS + 4000).unwrap();
    assert!(s.0.admit(request(1), NOW + 300, 300_001).is_ok());
}

/// P10: the state the start creates after its reads (`Runtime::start`)
/// takes the lag of those reads, stamped when they arrived, not when the
/// state applies the start's read again.
#[test]
fn p10_the_started_state_keeps_the_lag_of_the_start_reads() {
    let s = ready();
    let view = test_seller();
    let clock = TestClock::default();
    clock.mono.store(100_000, SeqCst);
    read(&view, &clock, NOW_MS, NOW_MS + 1000).unwrap();
    s.0.clock_started(&view.0);
    clock.mono.store(200_000, SeqCst);
    read(&s, &clock, NOW_MS + 1000, NOW_MS + 1000).unwrap();
    not_ready(s.0.admit(request(1), NOW + 300, 400_001).unwrap_err());
    assert!(s.0.admit(request(1), NOW + 300, 400_000).is_ok());
}

/// P8: the event view's lag is measured as in P10, so with no chain read the
/// model's offers are withdrawn once the monotonic clock is more than the
/// current `closing_s` (1,200 s) less the two times of P10 (900 s) past the
/// last fresh read, whatever the guest clock.
#[test]
fn p8_with_no_chain_read_offers_are_withdrawn_once_the_view_lag_leaves_a_new_deal_no_whole_service()
{
    let s = ready();
    let withdraws = |mono: u64| {
        s.0.tick(NOW + 5, mono)
            .iter()
            .any(|a| matches!(a, Action::Wallet(c) if c.method == "withdraw" && c.to == BOOK))
    };
    assert!(!withdraws(300_000));
    assert!(withdraws(300_001));
}

/// P16: the handover of a deal goes out whatever the event view's lag, also
/// of a closing deal.
#[test]
fn p16_a_handover_goes_out_whatever_the_view_lag() {
    let s = deadlines();
    for stream in [UNHANDED, ENDING] {
        let handover = WalletCall {
            to: stream,
            method: "handover".into(),
            body: handover(),
            value: 0,
        };
        s.0.handover_signed(stream, handover.body.clone(), 0)
            .unwrap();
        assert!(s.0.needs_handover(&stream));
        assert!(s.0.call_allowed(&handover, NOW + 5, 10_000_000));
    }
}

/// P2, P16: the address changes while the miner answers `POST /v1/handover`:
/// the answer with the earlier address is never sent.
#[test]
fn p16_an_answer_asked_for_before_the_address_change_is_refused() {
    let mut s = ready();
    let before = s.0.address_changes();
    let mut moved = config();
    moved["address"] = json!("moved.invalid:8701");
    s.configure(&serde_json::to_vec(&moved).unwrap()).unwrap();
    // The applied B updates the existing deal and does not close it.
    assert!(s.0.deal(&STREAM).unwrap().state().ends_at.is_none());
    assert!(s.0.needs_handover(&STREAM));
    assert!(!s
        .0
        .tick(NOW + 5, 10_000_000)
        .iter()
        .any(|a| matches!(a, Action::Wallet(c) if c.method == "close" && c.to == STREAM)));
    let call = WalletCall {
        to: STREAM,
        method: "handover".into(),
        body: handover(),
        value: 0,
    };
    not_ready(s.0.handover_signed(STREAM, handover(), before).unwrap_err());
    assert!(!s.call_allowed(&call));
    s.0.handover_signed(STREAM, handover(), before + 1).unwrap();
    assert!(s.call_allowed(&call));
    s.sent(&call);
    assert!(!s.call_allowed(&call));
}

#[test]
fn p13_before_the_first_chain_read_nothing_is_sent_and_no_request_is_admitted() {
    let mut s = test_seller();
    market_state(&mut s);
    let actions = s.0.tick(NOW, 0);
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::Wallet(_) | Action::SignOffer { .. })),
        "{actions:?}"
    );
    not_ready(s.0.admit(request(1), NOW, 0).unwrap_err());
    let withdraw = WalletCall {
        to: BOOK,
        method: "withdraw".into(),
        body: json!({"provider":PROVIDER}),
        value: 0,
    };
    assert!(!s.call_allowed(&withdraw), "no chain message at all");
    // The first chain read sets the clock: the registration challenge and
    // the offer follow, and the request is admitted.
    read(&s, &TestClock::default(), NOW_MS - 3000, NOW_MS).unwrap();
    assert!(s.call_allowed(&withdraw));
    assert!(s
        .0
        .tick(NOW, 0)
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })));
    assert!(s.0.admit(request(1), NOW, 0).is_ok());
}

#[test]
fn p13_a_guest_clock_that_cannot_be_set_gives_not_ready() {
    // The first read fails to set the clock: nothing is set, so `not_ready`.
    let mut s = test_seller();
    market_state(&mut s);
    not_ready(read(&s, &refusing(), NOW_MS - 3000, NOW_MS).unwrap_err());
    assert!(!s.0.clock_set.load(SeqCst));
    not_ready(s.0.admit(request(1), NOW, 0).unwrap_err());
    assert!(!s
        .0
        .tick(NOW, 0)
        .iter()
        .any(|a| matches!(a, Action::Wallet(_) | Action::SignOffer { .. })));
    // A later read still sets it, as a first read does, also back.
    read(&s, &TestClock::default(), NOW_MS + 3000, NOW_MS).unwrap();
    assert_eq!(guest(&s), NOW_MS);
    assert!(s.0.admit(request(1), NOW, 0).is_ok());
    // A failed forward set after it: `not_ready` until a read sets it again.
    not_ready(read(&s, &refusing(), NOW_MS + 1000, NOW_MS + 4000).unwrap_err());
    not_ready(s.0.admit(request(2), NOW + 1, 0).unwrap_err());
    read(&s, &TestClock::default(), NOW_MS + 1100, NOW_MS + 4100).unwrap();
    assert_eq!(guest(&s), NOW_MS + 4100);
    assert!(s.0.admit(request(2), NOW + 4, 0).is_ok());
}

/// P13: only a successful setting ends a failed one; a later read that needs
/// no setting, such as a lagging node's older block, leaves it failed.
#[test]
fn p13_only_a_successful_setting_ends_a_failed_one() {
    let s = ready();
    let clock = refusing();
    not_ready(read(&s, &clock, NOW_MS + 5000, NOW_MS + 7000).unwrap_err());
    not_ready(s.0.admit(request(1), NOW + 5, 0).unwrap_err());
    not_ready(read(&s, &clock, NOW_MS + 5100, NOW_MS + 2000).unwrap_err());
    not_ready(s.0.admit(request(1), NOW + 5, 0).unwrap_err());
    read(&s, &TestClock::default(), NOW_MS + 5200, NOW_MS + 7000).unwrap();
    assert!(s.0.admit(request(1), NOW + 7, 0).is_ok());
}

/// P13: a read is judged by the guest clock when it is applied, under the
/// program lock: another read moved the clock on to NOW + 10 s meanwhile, so a
/// block at NOW + 5 s sets nothing (every set of this clock would fail).
#[test]
fn p13_a_read_is_judged_by_the_guest_clock_when_it_is_applied() {
    let s = ready();
    let clock = refusing();
    clock.ms.store(NOW_MS + 10_000, SeqCst);
    s.0.check_clock(NOW_MS + 5000, &clock).unwrap();
    assert_eq!(clock.now_ms(), NOW_MS + 10_000);
}

/// The `close` calls among `actions`.
fn close_calls(actions: Vec<Action>) -> Vec<WalletCall> {
    actions
        .into_iter()
        .filter_map(|a| match a {
            Action::Wallet(c) if c.method == "close" => Some(c),
            _ => None,
        })
        .collect()
}

/// P8, P13: after the first setting, a failed one stops admission and, as a
/// failed P8 condition, the offers: their `withdraw` goes to the chain, and so
/// does any other message, here an idle deal's `close`, which the newest
/// block of a successful read decides (P15).
#[test]
fn p13_after_the_first_setting_a_failed_one_stops_admission_and_offers_only() {
    let mut s = ready();
    event(
        &mut s,
        BOOK,
        "tee.offer.stored",
        json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),"miner_pubkey":hex::encode(miner_key()),"signed_at":NOW}),
    );
    read(
        &s,
        &TestClock::default(),
        NOW_MS + 3_601_000,
        NOW_MS + 3_601_000,
    )
    .unwrap();
    not_ready(read(&s, &refusing(), NOW_MS + 3_601_000, NOW_MS + 3_604_000).unwrap_err());
    not_ready(s.0.admit(request(1), NOW + 3601, 0).unwrap_err());
    let actions = s.0.tick(NOW + 3601, 0);
    let close: Vec<_> = actions
        .iter()
        .filter(|a| matches!(a, Action::Wallet(c) if c.method == "close"))
        .cloned()
        .collect();
    assert!(!actions
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })));
    let withdraw = actions
        .into_iter()
        .find_map(|a| match a {
            Action::Wallet(c) if c.method == "withdraw" => Some(c),
            _ => None,
        })
        .expect("the offer is withdrawn");
    assert!(s.0.call_allowed(&withdraw, NOW + 3601, 0));
    let close = close_calls(close);
    assert_eq!(close.len(), 1, "the idle deal's close is decided");
    assert!(s.0.call_allowed(&close[0], NOW + 3601, 0));
}

/// P15: both closes, and their check at dispatch, are judged by the newest
/// block the seller program has read: a guest clock ahead of the chain sends
/// no `close` until that block passes the deal's time.
#[test]
fn p15_a_guest_clock_ahead_of_the_chain_sends_no_close_until_the_newest_block_passes_the_deal_time()
{
    let s = deadlines();
    let close = |to: [u8; 64]| WalletCall {
        to,
        method: "close".into(),
        body: json!({}),
        value: 0,
    };
    let ahead = NOW + 100;
    let clock = TestClock::default();
    let mut observed = Vec::new();
    for block_ms in [0, 20_999, 21_000, 30_999, 31_000] {
        clock.ms.store(ahead * 1000, SeqCst);
        s.0.check_clock(NOW_MS + block_ms, &clock).unwrap();
        assert_eq!(clock.now_ms(), ahead * 1000, "the guest clock stays ahead");
        let actions = s.0.tick(ahead, 0);
        observed.push((
            block_ms,
            closes(&actions, IDLE),
            closes(&actions, ENDING),
            s.0.call_allowed(&close(IDLE), ahead, 0),
            s.0.call_allowed(&close(ENDING), ahead, 0),
        ));
    }
    assert_eq!(
        observed,
        [
            (0, false, false, false, false),
            (20_999, false, false, false, false),
            (21_000, true, false, true, false),
            (30_999, false, false, true, false),
            (31_000, false, true, true, true),
        ]
    );
}

/// P13: after `Runtime::start`, whose view set the guest clock, the state it
/// creates is ready: its kept read, whose block is not later than the clock,
/// passes, so requests are admitted, the admitted body is sent and the offer
/// is signed.
#[test]
fn p13_after_the_start_sequence_the_program_is_ready() {
    let clock = TestClock::default();
    clock.ms.store(NOW_MS - 5000, SeqCst);
    let view = test_seller();
    view.0.check_clock(NOW_MS, &clock).unwrap();
    assert_eq!(clock.now_ms(), NOW_MS, "the view's first setting");
    // 200 ms later: the state `Runtime::start` creates.
    clock.ms.store(NOW_MS + 200, SeqCst);
    let mut s = test_seller();
    market_state(&mut s);
    s.0.clock_started(&view.0);
    s.0.check_clock(NOW_MS, &clock).unwrap();
    assert_eq!(clock.now_ms(), NOW_MS + 200, "never set back");
    assert!(s.0.admit(request(1), NOW, 0).is_ok());
    let actions = s.0.tick(NOW, 0);
    assert!(actions.iter().any(|a| matches!(a, Action::Admitted { .. })));
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. })));
}

/// Deals of `deadlines`: one without its handover, one idle and one closing.
const UNHANDED: [u8; 64] = stream_address(BOOK, 0x91);
const IDLE: [u8; 64] = stream_address(BOOK, 0x92);
const ENDING: [u8; 64] = stream_address(BOOK, 0x93);
const NONCE: [u8; 32] = [0x71; 32];
/// `ready` with deadlines after its chain read: `UNHANDED` without its
/// handover, `IDLE` idle 20 s from NOW, `ENDING` ending at
/// NOW + 30, the challenge `NONCE` expiring at NOW + 40, and the stored offer
/// signed at NOW with the offer lifetime 300 s.
fn deadlines() -> Seller {
    let mut s = ready();
    event(
        &mut s,
        BOOK,
        "tee.offer.stored",
        json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),"miner_pubkey":hex::encode(miner_key()),"signed_at":NOW}),
    );
    for (address, idle_s) in [(UNHANDED, 3600), (IDLE, 20), (ENDING, 3600)] {
        let mut fields = deal_fields(address);
        fields["stream_idle_s"] = json!(idle_s);
        event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
        event(&mut s, address, "tee.stream.funded", json!({"amount":1000}));
        s.stream_balance(address, Some(keep() + 1000));
    }
    event(
        &mut s,
        ENDING,
        "tee.stream.closing",
        json!({"ends_at":NOW + 30}),
    );
    let mut program = s.0.program();
    program.challenge_at = Some(NOW);
    program.challenge_nonce = Some(NONCE);
    program.challenge_expires_at = Some(NOW + 40);
    drop(program);
    s
}
fn closes(actions: &[Action], address: [u8; 64]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Wallet(c) if c.method == "close" && c.to == address))
}
/// The miner's status after a probe of the pair that passed `at_ms` after `NOW_MS`.
fn probed(s: &Seller, at_ms: u64) {
    let mut fresh = status(256, 4, true);
    fresh["profiles"][PROVIDER]["probe"][MODEL] =
        json!({"ok":true,"request_id":hex::encode([8;16]),"at":NOW_MS + at_ms});
    s.0.update_status(fresh).unwrap();
}

/// M P8, T section 10.9: the half-lifetime renewal needs current evidence
/// of its pair after the version's signature. A certified paid response
/// of the pair is such evidence, reusing a normal request; without any,
/// the version is not signed again from its startup qualification.
#[test]
fn p8_a_paid_response_after_the_signature_is_renewal_evidence() {
    for served in [false, true] {
        let s = deadlines();
        read(
            &s,
            &TestClock::default(),
            NOW_MS + 100_000,
            NOW_MS + 100_000,
        )
        .unwrap();
        if served {
            let admission = s.admit(request(1)).unwrap();
            let calls = s
                .finish(&admission, Some(certificate(STREAM, 1, 1)), true)
                .unwrap();
            assert_eq!(calls[0].method, "invoice");
        }
        read(
            &s,
            &TestClock::default(),
            NOW_MS + 150_000,
            NOW_MS + 150_000,
        )
        .unwrap();
        assert_eq!(signs(&s.0.tick(NOW + 150, 0)), served, "{served}");
    }
}

fn signs(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::SignOffer { .. }))
}
fn verifies(s: &Seller) -> bool {
    s.0.queued()
        .iter()
        .any(|a| matches!(a, Action::Wallet(c) if c.method == "verify"))
}
fn report() -> Value {
    json!({"evidence":"LOCAL DUMMY","key_manifest":"manifest"})
}

#[test]
fn p13_between_chain_reads_each_deadline_is_judged_by_the_current_guest_clock() {
    let s = deadlines();
    // No chain read after the first; the guest clock runs on. Each deadline
    // just before and just after it; the closes follow the chain (P15).
    let now = |at_ms: u64| (NOW_MS + at_ms) / 1000;
    let mut observed = Vec::new();
    s.0.attested_for(&NONCE, report(), now(40_000)).unwrap();
    observed.push(("challenge", 40_000, verifies(&s)));
    // P8: the renewal, at half of the offer lifetime from `signed_at`, is
    // judged on a new seller whose last chain read, at 147 s, says it is not
    // due yet. A probe that passed at 147 s is the pair's current evidence.
    let s = deadlines();
    read(
        &s,
        &TestClock::default(),
        NOW_MS + 147_000,
        NOW_MS + 147_000,
    )
    .unwrap();
    probed(&s, 147_000);
    for at_ms in [149_000, 150_000] {
        observed.push(("signed_at", at_ms, signs(&s.0.tick(now(at_ms), 0))));
    }
    assert_eq!(
        observed,
        [
            ("challenge", 40_000, false),
            ("signed_at", 149_000, false),
            ("signed_at", 150_000, true),
        ]
    );
}

/// M P10, T §17: a request reserves one maximal terminal record before its
/// number is consumed; with no room left it gets the receipt-free
/// `503 not_ready` and its number stays free.
#[test]
fn p10_a_full_seller_state_refuses_before_admission_and_keeps_n_free() {
    let s = ready();
    s.0.records.store(*RECORDS - 1, SeqCst);
    assert!(s.0.admit(request(1), NOW, 1).is_ok());
    assert_eq!(s.0.records.load(SeqCst), *RECORDS);
    not_ready(s.0.admit(request(2), NOW, 1).unwrap_err());
    assert_eq!(s.0.records.load(SeqCst), *RECORDS);
    // One record of room again: the same number is admitted.
    s.0.records.fetch_sub(1, SeqCst);
    assert!(s.0.admit(request(2), NOW, 1).is_ok());
}

/// M P10: concurrent admissions never hold more terminal records than the
/// sealed state bound allows.
#[test]
fn p10_concurrent_admissions_never_exceed_the_record_bound() {
    let s = ready();
    s.0.records.store(*RECORDS - 2, SeqCst);
    let s = &s;
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        (1..=6)
            .map(|n| scope.spawn(move || s.0.admit(request(n), NOW, 1).map(|_| ())))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 2);
    for refused in outcomes.into_iter().filter_map(Result::err) {
        not_ready(refused);
    }
    assert_eq!(s.0.records.load(SeqCst), *RECORDS);
}

/// T §12.3, M P10: the record keeps only the certificate's preimage and
/// signature, so its size is fixed by the format.
#[test]
fn p10_the_largest_record_bounds_the_seller_state() {
    let record = certificate_record(&json!({"preimage":"aa","sig":"bb","extra":"x".repeat(4096)}));
    assert_eq!(record, json!({"preimage":"aa","sig":"bb"}));
}

/// P8: the diagnostic follows the real tick even when no count changes.
#[test]
fn sale_blocked_conditional_gates() {
    fn reason(s: &mut Seller) -> Value {
        let body = s.capacity_turn(1);
        body["sale_blocked"][MODEL].clone()
    }
    let base = || {
        let mut s = test_seller();
        read(&s, &TestClock::default(), NOW_MS, NOW_MS).unwrap();
        market_state(&mut s);
        s
    };
    let mut s = base();
    assert_eq!(reason(&mut s), "sell");
    let mut s = base();
    s.0.program().market = None;
    assert_eq!(reason(&mut s), "market");
    let mut s = base();
    let mut quiet = status(256, 4, true);
    quiet["profiles"][PROVIDER]["probe"][MODEL] = Value::Null;
    s.update_status(quiet).unwrap();
    s.0.capacity_applied(1, Value::Null);
    let _ = s.tick();
    assert!(s.0.program().probe_claims.contains_key(PROVIDER));
    let mut limited = status(2, 2, true);
    limited["slots"]["max"] = json!(2);
    limited["slots"]["busy"] = json!(0);
    s.update_status(limited).unwrap();
    assert_eq!(reason(&mut s), "claim");
    let mut s = base();
    s.0.unpaid(UNPAID);
    assert_eq!(reason(&mut s), "wallet");
    let mut s = base();
    s.0.program().books_ready.clear();
    s.0.book_read(MODEL, false);
    assert_eq!(reason(&mut s), "book_read");
    s.0.book_read(MODEL, true);
    assert_eq!(reason(&mut s), "book");
    let mut s = base();
    s.0.program().critical.insert(NOW);
    assert_eq!(reason(&mut s), "ending");
    let mut s = base();
    s.0.program().probes_reconciled = false;
    assert_eq!(reason(&mut s), "reconcile");
    let mut s = base();
    let mut limited = config();
    limited["models"][MODEL][PROVIDER]["deals"] = json!(0);
    s.configure(&serde_json::to_vec(&limited).unwrap()).unwrap();
    assert_eq!(reason(&mut s), "demand");
    let mut s = base();
    s.0.book_offers(MODEL)
        .unwrap()
        .lock()
        .unwrap()
        .get_mut(PROVIDER)
        .unwrap()
        .withdrawn_at_start = false;
    assert_eq!(reason(&mut s), "withdrawal");
    let mut s = ready();
    let mut changed = config();
    changed["models"][MODEL][PROVIDER]["prices"][0] = json!(2_000_000);
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
    assert_eq!(reason(&mut s), "terms");
    // T section 10.9, X6: this exact signed version has lost its authority.
    let mut s = ready();
    {
        let offers = s.0.book_offers(MODEL).unwrap();
        let mut states = offers.lock().unwrap();
        let state = states.get_mut(PROVIDER).unwrap();
        state.protected = Some(ProtectedOffer {
            signed_at: state.active.as_ref().unwrap().signed_at,
            time: AppraisalTime {
                chain_time: NOW,
                policy_selection: [0; 32],
                policy_effective_at: 0,
                release_id: [0; 32],
                measurements_sha256: [0; 32],
            },
            registration: [0; 32],
            valid_until: NOW,
        });
        state.funds = Some(0);
    }
    assert_eq!(reason(&mut s), "protection");
    let mut s = ready();
    s.0.book_offers(MODEL)
        .unwrap()
        .lock()
        .unwrap()
        .get_mut(PROVIDER)
        .unwrap()
        .funds = None;
    assert_eq!(reason(&mut s), "standing");
    let mut s = base();
    let mut limited = config();
    limited["models"][MODEL][PROVIDER]["context_length"] = json!(CONTEXT_LENGTH + 1);
    s.configure(&serde_json::to_vec(&limited).unwrap()).unwrap();
    assert_eq!(reason(&mut s), "context");
}

#[test]
fn sale_blocked_probe_states() {
    for (probe, expected) in [
        (Value::Null, "probe"),
        (json!({"ok":false,"at":null}), "running"),
        (json!({"ok":false,"at":NOW}), "failed"),
        (
            json!({"ok":false,"at":NOW,"failure":"probe_auth"}),
            "probe_auth",
        ),
        (
            json!({"ok":false,"at":NOW,"failure":"probe_quota"}),
            "probe_quota",
        ),
        (
            json!({"ok":false,"at":NOW,"failure":"probe_429"}),
            "probe_429",
        ),
        (
            json!({"ok":false,"at":NOW,"failure":"probe_4xx"}),
            "probe_4xx",
        ),
        (
            json!({"ok":false,"at":NOW,"failure":"probe_5xx"}),
            "probe_5xx",
        ),
    ] {
        let mut s = test_seller();
        read(&s, &TestClock::default(), NOW_MS, NOW_MS).unwrap();
        market_state(&mut s);
        let mut input = status(256, 4, true);
        input["profiles"][PROVIDER]["probe"][MODEL] = probe;
        s.update_status(input).unwrap();
        let body = s.capacity_turn(1);
        assert_eq!(body["sale_blocked"][MODEL], expected);
    }
}
