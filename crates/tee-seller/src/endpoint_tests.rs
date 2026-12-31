//! M P8, T section 10.9: many endpoints side by side. One seller program
//! runs second by second against a miner core and Books that do what the
//! canon says of them: the core runs each claimed probe and reports it in
//! its status, a Book stores and deletes what the wallet sends. All of them
//! are local test doubles, never market contracts.
use super::{support::*, *};

/// `offer_lifetime_s` of `market()`.
const LIFETIME: u64 = 300;

/// How an endpoint answers probes: they pass, they fail, or they never end.
#[derive(Clone, Copy, PartialEq)]
enum Answers {
    Well,
    Badly,
    Never,
}

/// What a Book holds of one offer.
#[derive(Clone, Copy)]
struct Stored {
    slots: u64,
    signed_at: u64,
    expires_at: u64,
}

type Pair = (String, String);

struct World {
    s: Seller,
    /// The chain time in seconds.
    at: u64,
    /// C_local, and the level at which the pool of a host starts.
    local: u64,
    start: u64,
    /// The granted endpoints, and the level that each host has shown.
    endpoints: BTreeMap<String, Answers>,
    limits: BTreeMap<String, u64>,
    /// A model that fails every probe, also at an endpoint that answers well,
    /// and the highest level that a host bears.
    failing: Option<&'static str>,
    bears: u64,
    /// How many requests a host takes in a minute; the refused ones count too.
    per_minute: u64,
    minute: Vec<(u64, u64)>,
    /// Whether a failed group lowers the level of its host, as in the core.
    lowers: bool,
    /// The accepted `config`: the requested `deals` of each pair.
    requested: BTreeMap<Pair, u64>,
    sequence: u64,
    /// The core: the latest probe of each pair, the pairs that ever passed
    /// one, and the claims that run, each with the number of its probes.
    probes: BTreeMap<Pair, Value>,
    passed: BTreeSet<Pair>,
    running: Vec<(Value, u64)>,
    /// The endpoint of each claim, in their order, and the number of all probes.
    claimed: Vec<String>,
    sent: u64,
    /// The chain: the offers and deals, and each withdrawal of an offer.
    offers: BTreeMap<Pair, Stored>,
    deals: BTreeMap<[u8; 64], Pair>,
    withdrawn: Vec<(u64, Pair)>,
    refused: Vec<(u64, Pair)>,
    orders: u8,
    count: u64,
}

fn pair(model: &str, endpoint: &str) -> Pair {
    (model.to_owned(), endpoint.to_owned())
}
fn endpoint(i: usize) -> String {
    format!("https://host{i:02}.example/v1")
}
fn book_of(model: &str) -> [u8; 64] {
    let mut book = [0; 64];
    book[..32].copy_from_slice(&Sha256::digest(model.as_bytes()));
    book
}
fn new_seller() -> Seller {
    let mut identities = test_seller().0.identities;
    identities.book = Arc::new(|model: &str, _| Some(book_of(model)));
    let fees = Fees {
        rent_per_day: RENT_PER_DAY,
        payout: 3,
        invoice_report: 0,
        work: 0,
        deploy: DEPLOY_FEE,
    };
    Seller::new(identities, fees).unwrap()
}

impl World {
    /// A machine of `local` slots whose hosts start at the level `start`,
    /// with the requested `deals` of each pair, before its first second.
    fn new(local: u64, start: u64, requested: &[(&str, &str, u64)]) -> Self {
        let mut world = Self {
            s: new_seller(),
            at: NOW,
            local,
            start,
            endpoints: BTreeMap::new(),
            limits: BTreeMap::new(),
            failing: None,
            bears: u64::MAX,
            per_minute: u64::MAX,
            minute: Vec::new(),
            lowers: true,
            requested: BTreeMap::new(),
            sequence: 0,
            probes: BTreeMap::new(),
            passed: BTreeSet::new(),
            running: Vec::new(),
            claimed: Vec::new(),
            sent: 0,
            offers: BTreeMap::new(),
            deals: BTreeMap::new(),
            withdrawn: Vec::new(),
            refused: Vec::new(),
            orders: 0,
            count: 0,
        };
        for (model, endpoint, deals) in requested {
            world.request(model, endpoint, *deals);
        }
        world.start_program();
        world
    }
    /// The owner grants the endpoint and requests `deals` of the pair;
    /// `configure` applies it.
    fn request(&mut self, model: &str, endpoint: &str, deals: u64) {
        self.requested.insert(pair(model, endpoint), deals);
        self.endpoints
            .entry(endpoint.to_owned())
            .or_insert(Answers::Well);
        let host = endpoint_host(endpoint).to_owned();
        self.limits.entry(host).or_insert(self.start);
    }
    /// The owner takes the endpoint out of the config and revokes its grant.
    fn remove(&mut self, endpoint: &str) {
        self.requested.retain(|(_, other), _| other != endpoint);
        self.probes.retain(|(_, other), _| other != endpoint);
        self.endpoints.remove(endpoint);
        self.configure();
    }
    /// A start of the seller program, which reads the chain again.
    fn start_program(&mut self) {
        self.s = new_seller();
        self.s.check_clock(self.at * 1000, self.at * 1000).unwrap();
        self.event(PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()}));
        self.event(PARAMETERS, "tee.params.market", json!({"market":market()}));
        self.configure();
        let registration = registration(NOW, NOW + 86_400);
        self.event(SELLER_WALLET, "tee.registration_v2", registration);
        for (stream, (model, endpoint)) in self.deals.clone() {
            self.deployed(stream, &model, &endpoint);
        }
    }
    fn configure(&mut self) {
        let mut config = config();
        config["models"] = json!({});
        for ((model, endpoint), deals) in &self.requested {
            config["models"][model][endpoint] = json!({"prices":[1_000_000,250_000,2_000_000],
                "deals":deals,"context_length":CONTEXT_LENGTH});
        }
        self.s
            .configure(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        self.sequence += 1;
        let seq = self.sequence;
        self.s.0.capacity_applied(seq, self.s.0.sale_capacity(seq));
        let models: BTreeSet<String> = self.requested.keys().map(|(m, _)| m.clone()).collect();
        for model in models {
            let created = json!({"model_hash":hex::encode(Sha256::digest(model.as_bytes())),"flags":0,"model_name":model});
            self.event(book_of(&model), "tee.book.created", created);
        }
    }
    fn event(&mut self, source: [u8; 64], name: &str, data: Value) {
        self.count += 1;
        self.s
            .observe(Event {
                chain_order: String::new(),
                id: [b"endpoints".as_slice(), &self.count.to_be_bytes()].concat(),
                source,
                name: name.into(),
                data,
                block_time: self.at,
            })
            .unwrap();
    }

    /// One second: the chain view, the ended probes, the miner's status and
    /// one decision of the seller program with all that follows from it.
    fn second(&mut self) {
        self.at += 1;
        let ms = self.at * 1000;
        self.s.1 .0.store(ms, SeqCst);
        self.s.0.apply_update(ms, Vec::new(), &self.s.1).unwrap();
        self.end_probes();
        let read = self.s.0.begin_status_read().unwrap();
        let status = self.status();
        self.s.0.update_status_from_read(read, status).unwrap();
        for action in self.s.tick() {
            match action {
                Action::SignOffer { model, .. } => {
                    let reply = json!({"signed_at":self.at,"offer_sig":hex::encode([0x61;64])});
                    self.s.signed_offer(&model, reply).unwrap();
                }
                Action::ProbeClaim { body } => self.claim(body),
                Action::Wallet(call) => self.wallet(&call),
                _ => {}
            }
        }
        self.within_the_limits();
    }
    fn seconds(&mut self, seconds: u64) {
        for _ in 0..seconds {
            self.second();
        }
    }
    /// P8: the sum of all reservations and probes is at most C_local, and
    /// that of a host's pairs is at most the limit of the host.
    fn within_the_limits(&self) {
        let program = self.s.0.program();
        let reservations = self.s.0.reservations(&program);
        assert!(reservations.total <= self.local, "{}", reservations.total);
        let mut hosts: BTreeMap<&str, u64> = BTreeMap::new();
        for ((_, endpoint), pair) in &reservations.pairs {
            *hosts.entry(endpoint_host(endpoint)).or_default() += pair.reserved();
        }
        for (host, sum) in hosts {
            assert!(sum <= self.limits[host], "{host} {sum}");
        }
    }
    fn status(&self) -> Value {
        let busy: u64 = self.running.iter().map(|(_, members)| members).sum();
        let mut profiles = json!({});
        for endpoint in self.endpoints.keys() {
            let limit = self.limits[endpoint_host(endpoint)];
            let models: Vec<&String> = self
                .requested
                .keys()
                .filter(|(_, other)| other == endpoint)
                .map(|(model, _)| model)
                .collect();
            let probes = self.probes.iter().filter(|((_, e), _)| e == endpoint);
            let probes: Map<String, Value> = probes
                .map(|((model, _), entry)| (model.clone(), entry.clone()))
                .collect();
            let lengths: Map<String, Value> = models
                .iter()
                .map(|model| (model.to_string(), json!(CONTEXT_LENGTH)))
                .collect();
            profiles[endpoint] = json!({"plugin":"bench","models":models,"ready":true,
                "context_lengths":lengths,"slots":{"max":limit,"busy":0,"free":limit},
                "probe":probes});
        }
        let mut status = status(1, 1, true);
        status["slots"] = json!({"max":self.local,"busy":busy,"free":self.local - busy,
            "connections":1024});
        status["profiles"] = profiles;
        status
    }

    /// T section 10.9: the core starts the claimed group, or defers it when
    /// it could not show a level above the present one. A pair that never
    /// passed gets one probe, and only a trial of a passed pair runs more
    /// probes than the present level.
    fn claim(&mut self, body: Value) {
        let claim = &body["probe_claim"];
        let endpoint = claim["provider"].as_str().unwrap().to_owned();
        let key = pair(claim["model"].as_str().unwrap(), &endpoint);
        self.claimed.push(endpoint.clone());
        let limit = self.limits[endpoint_host(&endpoint)];
        let slots = claim["slots"].as_u64().unwrap();
        assert!(slots > 0, "{claim}");
        let latest = self.probes.get(&key);
        let trial = claim["total"].as_u64().unwrap() > limit
            && latest.is_some_and(|probe| probe["ok"] == true);
        if !self.endpoints.contains_key(&endpoint) || trial && slots <= limit {
            self.answer(&body, false);
            return;
        }
        let members = if latest.is_none() || !self.passed.contains(&key) {
            1
        } else if trial {
            slots
        } else {
            slots.min(limit.max(1))
        };
        self.sent += members;
        self.count += 1;
        let request = hex::encode(u128::from(self.count).to_be_bytes());
        self.probes.insert(
            key,
            json!({"request_id":request,"ok":false,"first_token_ms":0,"tokens_per_s":null,"at":null}),
        );
        self.running.push((body, members));
    }
    /// T section 10.9: a passed group raises the level of its host to its
    /// size, and a failed one within the present level lowers it to one less.
    /// A host that is overloaded answers too slowly, and its answers cost money; a
    /// refusal costs nothing.
    fn end_probes(&mut self) {
        for (body, members) in std::mem::take(&mut self.running) {
            let claim = &body["probe_claim"];
            let endpoint = claim["provider"].as_str().unwrap();
            let model = claim["model"].as_str().unwrap();
            let answers = match self.endpoints.get(endpoint) {
                Some(Answers::Never) => {
                    self.running.push((body, members));
                    continue;
                }
                Some(Answers::Well) => self.failing != Some(model),
                _ => false,
            };
            self.minute.retain(|(at, _)| at + 60 > self.at);
            let sent: u64 = self.minute.iter().map(|(_, members)| members).sum();
            self.minute.push((self.at, members));
            let paid = answers && sent < self.per_minute;
            let ok = paid && members <= self.bears && sent + members <= self.per_minute;
            let key = pair(model, endpoint);
            if let Some(entry) = self.probes.get_mut(&key) {
                entry["ok"] = json!(ok);
                entry["paid"] = json!(paid);
                entry["at"] = json!(self.at * 1000);
            }
            let limit = self.limits.get_mut(endpoint_host(endpoint)).unwrap();
            if ok {
                *limit = members.max(*limit);
                self.passed.insert(key);
            } else if self.lowers && members > 1 && members <= *limit {
                *limit = members - 1;
            }
            self.answer(&body, ok);
        }
    }
    fn answer(&self, body: &Value, ok: bool) {
        let id = &body["probe_claim"]["id"];
        let reply = json!({"probe_claim":{"id":id,"done":true,"ok":ok}});
        self.s.0.probe_claim_answer(body, &reply);
    }

    /// The wallet executes the call, and its receiver answers in the same
    /// second (W1, B1, B2, S5).
    fn wallet(&mut self, call: &WalletCall) {
        self.count += 1;
        let nonce = self.at * 1000 + self.count % 1000;
        self.s.flight_sent(call, nonce);
        self.s.sent(call);
        let sent = json!({"nonce":nonce,"to":hex::encode(call.to),"value":call.value.to_string()});
        self.event(SELLER_WALLET, "tee.wallet.sent", sent);
        let model = self.requested.keys().map(|(model, _)| model.clone());
        let offered = self.offers.keys().map(|(model, _)| model.clone());
        let model = model.chain(offered).find(|m| book_of(m) == call.to);
        match call.method.as_str() {
            "sell" => {
                let endpoint = call.body["offer"]["provider"].as_str().unwrap();
                let number = |name: &str| call.body[name].as_u64().unwrap();
                let key = pair(&model.unwrap(), endpoint);
                let left = self.offers.get(&key).filter(|old| old.expires_at > self.at);
                let slots = left.map_or(0, |old| old.slots) + number("add_slots");
                if slots == 0 {
                    // B1: a renewal needs an offer that has not ended.
                    self.refused.push((self.at, key));
                    let failed = json!({"to":hex::encode(call.to),"nonce":nonce,
                        "status":tee_market_api::status::NOT_COVERED});
                    return self.event(SELLER_WALLET, "tee.call.failed", failed);
                }
                let stored = Stored {
                    slots,
                    signed_at: number("signed_at"),
                    expires_at: number("expires_at"),
                };
                self.offers.insert(key, stored);
                self.event(call.to, "tee.offer.stored", stored_offer(call));
            }
            "withdraw" => {
                let endpoint = call.body["provider"].as_str().unwrap().to_owned();
                if let Some(model) = model {
                    let key = (model, endpoint);
                    if let Some(old) = self.offers.remove(&key) {
                        self.withdrawn.push((self.at, key.clone()));
                        self.deleted(&key, old.signed_at);
                    }
                }
            }
            _ if self.deals.contains_key(&call.to) => self.close(call.to),
            _ => {}
        }
    }
    fn deleted(&mut self, (model, endpoint): &Pair, signed_at: u64) {
        let data = json!({"seller_wallet":hex::encode(SELLER_WALLET),
            "provider":hex::encode(provider_digest(endpoint)),"signed_at":signed_at});
        self.event(book_of(model), "tee.offer.deleted", data);
    }
    /// B5: an order takes one slot of the pair's offer into a deal.
    fn order(&mut self, model: &str, endpoint: &str) -> [u8; 64] {
        self.count += 1;
        self.orders += 1;
        let stream = stream_address(book_of(model), self.orders);
        self.deals.insert(stream, pair(model, endpoint));
        self.deployed(stream, model, endpoint);
        let key = pair(model, endpoint);
        let offer = self.offers.get_mut(&key).expect("an offer");
        offer.slots -= 1;
        if let Stored {
            slots: 0,
            signed_at,
            ..
        } = *offer
        {
            self.offers.remove(&key);
            self.deleted(&key, signed_at);
        }
        stream
    }
    fn deployed(&mut self, stream: [u8; 64], model: &str, endpoint: &str) {
        let mut fields = deal_fields(stream);
        fields["provider"] = json!(endpoint);
        self.event(book_of(model), "tee.stream.deployed", pack(&fields));
        self.event(book_of(model), "tee.stream.rates", rates(&fields));
        self.event(stream, "tee.stream.funded", json!({"amount":1000}));
        self.s.stream_balance(stream, Some(keep() + 1000));
        self.event(stream, "tee.stream.handover", handover());
    }
    fn close(&mut self, stream: [u8; 64]) {
        self.deals.remove(&stream);
        let closing = json!({"requested_at":self.at + 1200});
        self.event(stream, "tee.stream.closing", closing);
    }

    /// The slots that the pair offers now.
    fn offered(&self, model: &str, endpoint: &str) -> u64 {
        self.offers
            .get(&pair(model, endpoint))
            .filter(|offer| offer.expires_at > self.at)
            .map_or(0, |offer| offer.slots)
    }
    /// Whether each requested pair of the endpoint offers all it requests,
    /// less its deals.
    fn sells(&self, endpoint: &str) -> bool {
        let pairs = self.requested.iter().filter(|((_, e), _)| e == endpoint);
        let mut pairs = pairs.peekable();
        assert!(pairs.peek().is_some(), "{endpoint} is not requested");
        pairs.into_iter().all(|(key, deals)| {
            let sold = self.deals.values().filter(|sold| *sold == key).count() as u64;
            self.offered(&key.0, endpoint) == deals - sold
        })
    }
    /// `seconds` during which each of the endpoints sells all the time.
    fn all_sell(&mut self, endpoints: &[String], seconds: u64) {
        for _ in 0..seconds {
            self.second();
            for endpoint in endpoints {
                assert!(self.sells(endpoint), "+{} {endpoint}", self.at - NOW);
            }
        }
    }
}

/// `count` endpoints on different hosts, each with one model that all of
/// them list and two of its own, one slot for each pair.
fn many(local: u64, start: u64, count: usize) -> (World, Vec<String>) {
    let endpoints: Vec<String> = (0..count).map(endpoint).collect();
    let mut world = World::new(local, start, &[("shared", &endpoints[0], 1)]);
    for (i, endpoint) in endpoints.iter().enumerate() {
        world.request("shared", endpoint, 1);
        world.request(&format!("own-{i}-a"), endpoint, 1);
        world.request(&format!("own-{i}-b"), endpoint, 1);
    }
    world.configure();
    (world, endpoints)
}

/// The machine of the defect: 25 slots, the first endpoint sells 4 slots of
/// each of its 4 models, and a limit of a host is all of C_local.
fn first_sells() -> (World, String, String) {
    let (first, second) = (endpoint(0), endpoint(1));
    let models = ["a", "b", "c", "d"].map(|model| (model, first.as_str(), 4));
    let mut world = World::new(25, 25, &models);
    world.seconds(20);
    assert!(world.sells(&first));
    (world, first, second)
}

/// M P8: "The unused part of a limit is not a reservation: it never keeps
/// another endpoint from its probe, its offer or its renewal." An endpoint
/// that comes to one with spare room is probed and offered, and the offers of
/// the first one stay as they are.
#[test]
fn p8_an_endpoint_added_beside_one_with_spare_room_is_probed_and_offered() {
    let (mut world, first, second) = first_sells();
    let before: Vec<u64> = world.offers.values().map(|o| o.signed_at).collect();
    for model in ["x", "y", "z"] {
        world.request(model, &second, 1);
    }
    world.configure();
    world.seconds(20);
    assert!(world.sells(&second), "{:?}", world.claimed);
    assert!(world.sells(&first) && world.withdrawn.is_empty());
    let after = world.offers.iter().filter(|((_, e), _)| *e == first);
    assert_eq!(after.map(|(_, o)| o.signed_at).collect::<Vec<_>>(), before);
}

/// M P8: every offer of 2, 3 and more endpoints, each with several models,
/// renews over three lifetimes without one paid request, as long as a slot of
/// C_local is free for the probes. No offer is withdrawn or runs out.
#[test]
fn p8_idle_offers_of_many_endpoints_renew_over_several_lifetimes() {
    for (local, count) in [(25, 2), (25, 3), (25, 8), (50, 16)] {
        let (mut world, endpoints) = many(local, local, count);
        world.seconds(120);
        world.all_sell(&endpoints, 3 * LIFETIME);
        assert!(world.withdrawn.is_empty(), "{count}");
        let renewed = world.offers.values().map(|offer| offer.signed_at).min();
        assert!(renewed > Some(NOW + 2 * LIFETIME), "{count}");
    }
}

/// M P8: more endpoints than slots. While the offers hold all of C_local no
/// probe starts; each time slots return, the endpoints that wait are probed in
/// turn, so within a few lifetimes each one was probed and offered.
#[test]
fn p8_more_endpoints_than_slots_are_all_probed_and_offered_in_turn() {
    let (mut world, endpoints) = many(5, 5, 9);
    let mut offered = BTreeSet::new();
    for _ in 0..6 * LIFETIME {
        world.second();
        offered.extend(world.offers.keys().map(|(_, endpoint)| endpoint.clone()));
    }
    let probed: BTreeSet<String> = world.claimed.iter().cloned().collect();
    assert_eq!(probed.len(), endpoints.len(), "{probed:?}");
    assert_eq!(offered.len(), endpoints.len(), "{offered:?}");
}

/// M P8: two endpoints that each request all of C_local. Neither the request
/// nor the unused limit of one holds the other's probe back: also after both
/// offers ended unproved at their signed expiry, the pairs are probed and
/// offered again.
#[test]
fn p8_two_endpoints_that_request_all_slots_never_stop_each_other() {
    let (first, second) = (endpoint(0), endpoint(1));
    let mut world = World::new(5, 5, &[("a", &first, 5), ("b", &second, 5)]);
    let mut last = NOW;
    let mut offered = BTreeSet::new();
    while world.at < NOW + 4 * LIFETIME {
        world.second();
        if !world.offers.is_empty() {
            last = world.at;
            offered.extend(world.offers.keys().map(|(_, endpoint)| endpoint.clone()));
        }
        assert!(world.at - last < 30, "no offer since +{}", last - NOW);
    }
    assert_eq!(offered.len(), 2, "{offered:?}");
}

/// M P8: "Without a free slot no probe starts, and no offer ends for that
/// reason before its signed expiry." Then its slots return, a probe runs in
/// them and the pair is offered again.
#[test]
fn p8_a_full_machine_loses_no_offer_before_its_signed_expiry() {
    let first = endpoint(0);
    let mut world = World::new(4, 4, &[("a", &first, 4)]);
    world.seconds(10);
    assert_eq!(world.offered("a", &first), 4);
    let second = endpoint(1);
    world.request("b", &second, 1);
    world.configure();
    let probes = world.claimed.len();
    let expires_at = world.offers[&pair("a", &first)].expires_at;
    while world.at + 1 < expires_at {
        world.second();
        assert_eq!(world.offered("a", &first), 4, "+{}", world.at - NOW);
    }
    assert_eq!(world.claimed.len(), probes, "no slot was free");
    assert!(world.withdrawn.is_empty());
    world.seconds(20);
    assert_eq!(world.withdrawn.len(), 1);
    assert_eq!(world.offered("a", &first), 4);
    assert!(world.claimed[probes..].contains(&second));
}

/// M P8: the slots that come free one after another go to the waiting
/// endpoints in turn, until each of them is probed and offered.
#[test]
fn p8_free_slots_of_a_full_machine_go_to_the_waiting_endpoints_in_turn() {
    let first = endpoint(0);
    let mut world = World::new(4, 4, &[("a", &first, 4)]);
    world.seconds(10);
    let deals: Vec<_> = (0..4).map(|_| world.order("a", &first)).collect();
    // The owner requests less of the first endpoint and adds three others.
    world.request("a", &first, 1);
    let waiting = [endpoint(1), endpoint(2), endpoint(3)];
    for endpoint in &waiting {
        world.request("b", endpoint, 1);
    }
    world.configure();
    world.claimed.clear();
    world.seconds(10);
    assert!(world.claimed.is_empty(), "the deals hold every slot");
    for (i, deal) in deals.into_iter().take(3).enumerate() {
        world.close(deal);
        world.seconds(10);
        assert!(waiting[..=i].iter().all(|endpoint| world.sells(endpoint)));
    }
    assert_eq!(world.claimed, waiting);
}

/// M P8: "An endpoint that is added, fails or is removed changes nothing in
/// the standing offers and the deals of the endpoints on other hosts." One
/// endpoint fails, one stops answering, one is removed and one is added
/// again; over three lifetimes the others sell all the time and keep their
/// deals.
#[test]
fn p8_a_failed_slow_removed_or_added_endpoint_changes_nothing_for_the_others() {
    let (mut world, endpoints) = many(25, 25, 5);
    // The failed host keeps spare room for the renewals after its recovery.
    world.lowers = false;
    world.seconds(60);
    let streams = [0, 1].map(|i| world.order("shared", &endpoints[i]));
    world.seconds(5);
    let others = &endpoints[..2];
    let (failed, slow, removed) = (&endpoints[2], &endpoints[3], &endpoints[4]);
    world.endpoints.insert(failed.clone(), Answers::Badly);
    // The miner clears the entry of a pair whose ordinary request failed.
    world.probes.retain(|(_, endpoint), _| endpoint != failed);
    world.endpoints.insert(slow.clone(), Answers::Never);
    world.all_sell(others, LIFETIME);
    assert!(!world.sells(failed) && !world.sells(slow));
    world.remove(removed);
    world.all_sell(others, LIFETIME);
    assert!(world.offers.keys().all(|(_, endpoint)| endpoint != removed));
    for model in ["shared", "own-4-a", "own-4-b"] {
        world.request(model, removed, 1);
    }
    world.configure();
    world.endpoints.insert(failed.clone(), Answers::Well);
    world.endpoints.insert(slow.clone(), Answers::Well);
    world.all_sell(others, 60);
    world.all_sell(&endpoints, LIFETIME);
    assert!(streams.iter().all(|deal| world.deals.contains_key(deal)));
    let touched = |(_, (_, endpoint)): &(u64, Pair)| others.contains(endpoint);
    assert!(!world.withdrawn.iter().any(touched));
}

/// M P8, T section 10.9: a model whose probe always fails is tried again at
/// each trigger, and still the other models of its endpoint renew.
#[test]
fn p8_a_failing_model_does_not_hold_back_the_renewals_of_its_endpoint() {
    let (first, second) = (endpoint(0), endpoint(1));
    let good = [
        ("a", first.as_str(), 1),
        ("b", &first, 1),
        ("c", &second, 1),
    ];
    let mut world = World::new(25, 25, &good);
    world.seconds(20);
    world.request("bad", &first, 1);
    world.failing = Some("bad");
    world.configure();
    for _ in 0..3 * LIFETIME {
        world.second();
        for (model, endpoint, _) in good {
            let offered = world.offered(model, endpoint);
            assert_eq!(offered, 1, "+{} {model}", world.at - NOW);
        }
    }
    assert!(world.withdrawn.is_empty());
}

/// M P8, P3: a restart with many endpoints withdraws what the Books still
/// hold, counts the deals first, and probes and offers every endpoint again.
#[test]
fn p8_after_a_restart_every_endpoint_is_offered_again() {
    let (mut world, endpoints) = many(30, 30, 8);
    world.seconds(60);
    for endpoint in &endpoints[..3] {
        world.order("shared", endpoint);
    }
    world.seconds(5);
    // The miner starts again too: it has no probe result left.
    world.probes.clear();
    world.running.clear();
    world.start_program();
    world.seconds(60);
    world.all_sell(&endpoints, 2 * LIFETIME);
    assert_eq!(world.deals.len(), 3);
}

/// M P8, T section 4: two endpoints on one host share its limit: both are
/// probed, and together they offer no more than the limit. An endpoint on
/// another host has its own.
#[test]
fn p8_two_endpoints_on_one_host_share_its_limit() {
    let paths = ["https://host.example/v1", "https://host.example/v2"];
    let other = endpoint(0);
    let requested = [("a", paths[0], 2), ("a", paths[1], 2), ("a", &other, 2)];
    let mut world = World::new(25, 1, &requested);
    // The host bears three requests at once, not the four that are requested.
    world.bears = 3;
    world.limits.insert(endpoint_host(paths[0]).to_owned(), 3);
    world.seconds(LIFETIME);
    let shared = paths.map(|path| world.offered("a", path));
    assert_eq!((shared.iter().sum(), world.offered("a", &other)), (3, 2));
    assert!(paths
        .iter()
        .all(|path| world.claimed.iter().any(|c| c == path)));
}

/// M P8: each waiting endpoint "gets one in turn", also one that shares its
/// host with an endpoint that fails and waits again at once. Whichever of the
/// four endpoints fail, every other one is probed and offered.
#[test]
fn p8_endpoints_that_always_fail_never_take_the_turn_of_another() {
    let shared = ["https://host01.example/v1", "https://host01.example/v2"];
    let endpoints = [
        endpoint(0),
        shared[0].to_owned(),
        shared[1].to_owned(),
        endpoint(2),
    ];
    for failing in 0..1 << endpoints.len() {
        let requested: Vec<_> = endpoints.iter().map(|e| ("a", e.as_str(), 1)).collect();
        let mut world = World::new(25, 1, &requested);
        let fails = |i: &usize| failing & (1 << i) != 0;
        for i in (0..endpoints.len()).filter(fails) {
            world.endpoints.insert(endpoints[i].clone(), Answers::Badly);
        }
        world.seconds(60);
        for i in (0..endpoints.len()).filter(|i| !fails(i)) {
            assert!(world.sells(&endpoints[i]), "{failing:04b} {i}");
        }
    }
}

/// T section 10.9: "a first unknown pool starts at one". Every endpoint
/// starts at one slot, and groups raise each to what it requests. Then the
/// idle offers fill the limits of their hosts: each one ends at its signed
/// expiry, and its pair is probed and offered again at once.
#[test]
fn t10_9_pools_that_start_at_one_all_reach_their_requests() {
    let (mut world, endpoints) = many(25, 1, 6);
    world.seconds(2 * LIFETIME);
    for endpoint in &endpoints {
        assert_eq!(world.limits[endpoint_host(endpoint)], 3, "{endpoint}");
    }
    let mut last: BTreeMap<Pair, u64> = BTreeMap::new();
    for _ in 0..4 * LIFETIME {
        world.second();
        for key in world.requested.keys() {
            let last = last.entry(key.clone()).or_insert(world.at);
            if world.offered(&key.0, &key.1) > 0 {
                *last = world.at;
            }
            assert!(world.at - *last < 30, "+{} {key:?}", *last - NOW);
        }
    }
    let second = endpoint(1);
    // The first endpoint reached 20; then the owner requests 2 of it.
    let mut world = World::new(25, 1, &[("a", &endpoints[0], 20)]);
    world.seconds(20);
    assert_eq!(world.limits[endpoint_host(&endpoints[0])], 20);
    world.request("a", &endpoints[0], 2);
    world.request("b", &second, 10);
    world.configure();
    world.seconds(20);
    assert_eq!(
        world.limits[endpoint_host(&second)],
        10,
        "{:?}",
        world.claimed
    );
}

/// T section 10.9: "A group that tests a higher limit leaves free the slots
/// that qualified pairs request within their present limits and have not
/// reserved yet"; one probe holds one slot only until its outcome, and then
/// the next version of the offer reserves it.
#[test]
fn t10_9_a_probe_gives_a_requested_slot_back_and_a_group_never_takes_one() {
    let (first, second) = (endpoint(0), endpoint(1));
    // Without a registration nothing is offered, so the slots of the first
    // endpoint stay requested and not reserved while the second is probed.
    let waiting = |start, deals| {
        let mut world = World::new(4, start, &[("a", &first, 4)]);
        let registration = world.s.0.program().registration.take();
        world.seconds(20);
        world.request("b", &second, deals);
        world.configure();
        world.claimed.clear();
        (world, registration)
    };
    let held = |world: &World| {
        let program = world.s.0.program();
        program.probe_claims.values().map(|c| c.slots).sum::<u64>()
    };
    let (mut world, registration) = waiting(4, 1);
    world.endpoints.insert(second.clone(), Answers::Badly);
    world.second();
    assert_eq!((held(&world), &world.claimed), (1, &vec![second.clone()]));
    world.s.0.program().registration = registration;
    world.endpoints.insert(second.clone(), Answers::Well);
    world.request("b", &second, 0);
    world.configure();
    world.seconds(LIFETIME);
    assert_eq!(world.offered("a", &first), 4);

    let (mut world, _) = waiting(1, 4);
    // Its first slot, still requested, was left out of its own group.
    assert_eq!(world.limits[endpoint_host(&first)], 3);
    world.seconds(20);
    assert_eq!(world.limits[endpoint_host(&second)], 1, "no group ran");
}

/// M P8, T section 10.9: a model that was sold fails for seconds, in a
/// request or in its renewal probe. While the other models of its endpoint
/// stay qualified, that says nothing about the level of the host: their offers
/// stay as they are, and the model sells again at the next probe after it, which
/// comes at most 15 seconds after the last failed one.
#[test]
fn p8_a_sold_model_that_fails_for_seconds_takes_nothing_from_its_endpoint() {
    let first = endpoint(0);
    let models = ["a", "b", "bad", "c"];
    for (count, request, outage) in [
        (3, true, 10),
        (3, false, 10),
        (4, true, 3),
        (4, true, 5),
        (4, true, 10),
    ] {
        let requested: Vec<_> = models[..count]
            .iter()
            .map(|model| (*model, first.as_str(), 4))
            .collect();
        let mut world = World::new(25, 25, &requested);
        world.seconds(20);
        assert!(world.sells(&first));
        world.failing = Some("bad");
        if request {
            // The miner clears the entry of a pair whose ordinary request failed.
            world.probes.remove(&pair("bad", &first));
        }
        let mut failed = None;
        for _ in 0..3 * LIFETIME {
            world.second();
            if world.offered("bad", &first) == 0 {
                failed.get_or_insert(world.at);
            }
            let about = format!("{count} {request} {outage} +{}", world.at - NOW);
            assert_eq!(world.limits[endpoint_host(&first)], 25, "{about}");
            for (model, ..) in requested.iter().filter(|(model, ..)| *model != "bad") {
                assert_eq!(world.offered(model, &first), 4, "{about} {model}");
            }
            if failed.is_some_and(|at| world.at >= at + outage) {
                world.failing = None;
            }
            if failed.is_some_and(|at| world.at > at + outage + 15 + 2) {
                assert!(world.sells(&first), "{about}");
            }
        }
        assert!(failed.is_some());
        assert!(world.withdrawn.iter().all(|(_, (model, _))| model == "bad"));
    }
}

/// Runs `world` for `seconds` with steady buyers of `model`: they take each
/// slot five seconds after its offer and close each deal after a hundred.
fn buyers(world: &mut World, model: &str, endpoint: &str, seconds: u64) {
    let mut open = Vec::new();
    let mut offered = 0;
    for _ in 0..seconds {
        world.second();
        offered = if world.offered(model, endpoint) > 0 {
            offered + 1
        } else {
            0
        };
        if offered == 5 {
            open.push((world.at, world.order(model, endpoint)));
            offered = 0;
        }
        if open.first().is_some_and(|(at, _)| world.at >= at + 100) {
            world.close(open.remove(0).1);
        }
    }
}

/// M P8, T section 10.9: a host starts at one and its first model has steady
/// buyers. The models that wait for their first probe, from the start or added
/// later, are probed and offered: their host reaches the level that all its
/// models request.
#[test]
fn t10_9_a_waiting_model_gets_its_level_beside_one_with_steady_buyers() {
    let first = endpoint(0);
    for alone in [0, LIFETIME] {
        let mut world = World::new(25, 1, &[("a", &first, 4)]);
        buyers(&mut world, "a", &first, alone);
        world.request("b", &first, 4);
        world.request("c", &first, 4);
        world.configure();
        buyers(&mut world, "a", &first, 20);
        let offered = ["b", "c"].map(|model| world.offered(model, &first));
        assert!(
            offered.iter().all(|slots| *slots > 0),
            "{alone} {offered:?}"
        );
        assert_eq!(world.limits[endpoint_host(&first)], 12);
    }
}

/// T section 10.9: "On failed/stale trial retain only still-demonstrated
/// capacity". The host got weaker; its only model fails a trial of a higher
/// level, and the groups after it find the level that the host still bears.
#[test]
fn t10_9_after_a_failed_trial_a_model_alone_shows_the_level_again() {
    let first = endpoint(0);
    let mut world = World::new(25, 1, &[("a", &first, 4)]);
    world.seconds(20);
    assert_eq!(world.limits[endpoint_host(&first)], 4);
    world.bears = 2;
    world.request("a", &first, 8);
    world.configure();
    // The groups run once the offer that holds the slots of the host ended.
    world.seconds(LIFETIME + 20);
    assert_eq!(world.limits[endpoint_host(&first)], 2);
    assert_eq!(world.offered("a", &first), 2);
}

/// `models` models that request `deals` each at a host that starts at one and
/// `bears` a level, the last of them `late` seconds after the others. Two
/// lifetimes later: how many probes 20 lifetimes take, in how many of their
/// seconds some model has no offer, and the world after them.
fn at_a_host_that_bears(models: usize, deals: u64, bears: u64, late: u64) -> (u64, u64, World) {
    let (first, names) = (endpoint(0), ["a", "b", "c", "d"]);
    let (last, others) = names[..models].split_last().unwrap();
    let others: Vec<_> = others.iter().map(|m| (*m, first.as_str(), deals)).collect();
    let mut world = World::new(300, 1, &others);
    world.bears = bears;
    world.seconds(late);
    world.request(last, &first, deals);
    world.configure();
    world.seconds(2 * LIFETIME);
    world.sent = 0;
    let mut unsold = 0;
    for _ in 0..20 * LIFETIME {
        world.second();
        unsold += u64::from(
            names[..models]
                .iter()
                .any(|m| world.offered(m, &first) == 0),
        );
    }
    (world.sent, unsold, world)
}

/// T section 10.9: the models request four slots more than their host bears, so
/// the trial of their requests fails at each renewal. It is one model's trial: it
/// ends neither the qualification of another, whose own trial failed before, nor
/// is the recovery of that one a reason for the next trial.
#[test]
fn t10_9_the_failed_trials_of_two_models_do_not_start_each_other() {
    let (sent, _, world) = at_a_host_that_bears(4, 4, 12, 200);
    // At most two trials and two probes of each model in a lifetime.
    assert!(sent <= 20 * 2 * (16 + 4), "{sent} probes");
    assert_eq!(world.limits[endpoint_host(&endpoint(0))], 12);
}

/// T section 10.9 "reduce/defer and retry": a host takes fewer requests in a
/// minute than its models request slots, and counts the refused ones too. After
/// a failed trial the seller asks it less and less often, so the minute empties
/// and the host is sold again in each lifetime.
#[test]
fn t10_9_a_limit_of_requests_per_minute_takes_no_host_off_sale_for_good() {
    let first = endpoint(0);
    for (models, per_minute, late) in [(2, 17, 0), (2, 17, 10), (3, 20, 10), (3, 24, 75)] {
        let (last, others) = ["a", "b", "c"][..models].split_last().unwrap();
        let requested: Vec<_> = others.iter().map(|m| (*m, first.as_str(), 8)).collect();
        let mut world = World::new(300, 1, &requested);
        world.per_minute = per_minute;
        world.seconds(late);
        world.request(last, &first, 8);
        world.configure();
        world.seconds(2 * LIFETIME);
        let sold = [(); 8].map(|()| {
            let mut sold = 0;
            for _ in 0..LIFETIME {
                world.second();
                sold += u64::from(world.offers.values().any(|o| o.expires_at > world.at));
            }
            sold
        });
        let about = format!("{models} at {per_minute}, +{late}: {sold:?}");
        assert!(sold.iter().all(|sold| *sold > LIFETIME / 2), "{about}");
    }
}

/// T section 10.9 "reduce/defer and retry": after a failed group the next one of
/// the pair comes after 1, 5 and 15 seconds and then once a minute, or once in ten
/// minutes when a group of the row cost money. A pass, a new `config`, a new
/// credential and a lower level of the host end the row.
#[test]
fn t10_9_a_failed_pair_is_probed_again_after_the_fixed_pauses() {
    let first = endpoint(0);
    // The seconds from each claim to the next one; a group itself takes one.
    let pauses = |world: &mut World, count: usize| -> Vec<u64> {
        let claim = |world: &mut World| {
            let claimed = world.claimed.len();
            while world.claimed.len() == claimed {
                world.second();
            }
            world.at
        };
        let mut last = claim(world);
        (0..count)
            .map(|_| claim(world) - std::mem::replace(&mut last, world.at))
            .collect()
    };
    let pauses = |world: &mut World, count| -> Vec<u64> {
        pauses(world, count).iter().map(|s| s - 1).collect()
    };
    let start = |answers: Answers, bears: u64| {
        let mut world = World::new(25, 1, &[("a", &first, 1)]);
        world.endpoints.insert(first.clone(), answers);
        world.bears = bears;
        world
    };
    // It refuses, or its answers are too slow already one by one.
    let refuses = || start(Answers::Badly, u64::MAX);
    let slow = || start(Answers::Well, 0);
    assert_eq!(pauses(&mut refuses(), 6), [1, 5, 15, 60, 60, 60]);
    assert_eq!(pauses(&mut slow(), 6), [1, 5, 15, 600, 600, 600]);
    // One group that cost money is enough, before and after the refusals.
    let mut world = slow();
    assert_eq!(pauses(&mut world, 1), [1]);
    world.endpoints.insert(first.clone(), Answers::Badly);
    assert_eq!(pauses(&mut world, 3), [15, 600, 600]);
    let mut world = refuses();
    assert_eq!(pauses(&mut world, 4), [1, 5, 15, 60]);
    world.endpoints.insert(first.clone(), Answers::Well);
    world.bears = 0;
    assert_eq!(pauses(&mut world, 2), [600, 600]);
}
#[test]
fn t10_9_a_pass_a_config_and_a_credential_end_the_pauses() {
    let first = endpoint(0);
    let away = || {
        let mut world = World::new(25, 1, &[("a", &first, 1)]);
        world.seconds(20);
        assert!(world.sells(&first));
        world.endpoints.insert(first.clone(), Answers::Badly);
        // The miner clears the entry of a pair whose ordinary request failed.
        world.probes.remove(&pair("a", &first));
        world.claimed.clear();
        world
    };
    // In three hours it gets one probe a minute, and it is sold within a minute
    // after its return; the next failure starts with the short pauses again.
    let mut world = away();
    world.seconds(3 * 3600);
    assert!((176..=182).contains(&world.claimed.len()));
    assert!(!world.sells(&first));
    world.endpoints.insert(first.clone(), Answers::Well);
    world.seconds(65);
    assert!(world.sells(&first));
    world.endpoints.insert(first.clone(), Answers::Badly);
    world.probes.remove(&pair("a", &first));
    world.seconds(5);
    world.endpoints.insert(first.clone(), Answers::Well);
    world.seconds(12);
    assert!(world.sells(&first));
    for config in [true, false] {
        let mut world = away();
        world.seconds(3600);
        // In the middle of a pause.
        let claimed = world.claimed.len();
        while world.claimed.len() == claimed {
            world.second();
        }
        world.seconds(10);
        world.endpoints.insert(first.clone(), Answers::Well);
        world.second();
        assert!(!world.sells(&first));
        if config {
            world.configure();
        } else {
            world.probes.clear();
        }
        world.seconds(3);
        assert!(world.sells(&first), "{config}");
    }
}

/// T section 10.9 "reduce/defer": the host bears much less than before. Each
/// failed group lowers its level, so the next one asks for something else and
/// does not wait: the host sells what it still bears in minutes.
#[test]
fn t10_9_a_host_that_got_much_weaker_is_lowered_without_a_wait() {
    let first = endpoint(0);
    let mut world = World::new(300, 1, &[("a", &first, 40)]);
    world.seconds(20);
    assert_eq!(world.limits[endpoint_host(&first)], 40);
    world.bears = 5;
    world.request("a", &first, 48);
    world.configure();
    // The groups run once the offer that holds the slots of the host ended.
    world.seconds(LIFETIME + 2 * 40);
    assert_eq!(world.limits[endpoint_host(&first)], 5);
    assert_eq!(world.offered("a", &first), 5);
}

/// T section 10.9 "reduce/defer and retry": a host bears a little less than its
/// models request. After the failed trial of all requests the next one goes half
/// of the way, so the host sells the level that it bears. A lifetime takes at most
/// two trials of the level that failed and two probes of each model. Once the host
/// bears more, it sells all requests.
#[test]
fn t10_9_a_host_that_bears_a_little_less_than_the_requests_sells_what_it_bears() {
    let first = endpoint(0);
    let host = endpoint_host(&first);
    for (models, deals, bears) in [(1, 24, 23), (3, 8, 23), (2, 4, 7)] {
        let (sent, _, mut world) = at_a_host_that_bears(models, deals, bears, 0);
        let about = format!("{models} x {deals}: {sent} probes");
        assert_eq!(world.limits[host], bears, "{about}");
        assert!(sent <= 20 * 2 * (bears + 1 + models as u64), "{about}");
        world.bears = u64::MAX;
        world.seconds(2 * LIFETIME);
        assert_eq!(world.limits[host], bears + 1, "{about}");
    }
    // One step at each renewal, not one after the other in the same minute. A host
    // that failed once and then bears everything needs two; after a new `config` the
    // next trial is one of all requests again.
    let levels = |then: u64, config: bool| {
        let mut world = World::new(300, 1, &[("a", &first, 24)]);
        world.bears = 23;
        [(); 6].map(|()| {
            world.seconds(LIFETIME);
            world.bears = then;
            if config {
                world.configure();
            }
            world.limits[host]
        })
    };
    let all = [
        levels(23, false),
        levels(u64::MAX, false),
        levels(u64::MAX, true),
    ];
    assert_eq!(
        all,
        [
            [1, 1, 13, 13, 13, 19],
            [1, 1, 13, 24, 24, 24],
            [1, 1, 24, 24, 24, 24]
        ]
    );
    // A level that the host shows in another way ends the memory too.
    let mut world = World::new(25, 1, &[("a", &first, 40)]);
    world.bears = 5;
    world.seconds(LIFETIME);
    assert_eq!(world.limits[host], 1);
    (world.local, world.bears) = (300, u64::MAX);
    world.limits.insert(host.to_owned(), 30);
    world.seconds(3 * LIFETIME);
    assert_eq!(world.limits[host], 40);
}

/// T section 10.9: one model of a host that starts at one never passes its
/// probe. The other one still raises the host to what both request, whichever
/// of them is probed first, and its next version offers all its slots.
#[test]
fn t10_9_a_model_that_never_passes_keeps_no_higher_level_from_its_host() {
    let first = endpoint(0);
    for good in ["a", "good"] {
        let mut world = World::new(25, 1, &[(good, &first, 4), ("bad", &first, 4)]);
        world.failing = Some("bad");
        world.seconds(10);
        assert_eq!(world.limits[endpoint_host(&first)], 8, "{good}");
        // The trial goes before the failed pair's next probe, so also before the first offer when
        // that pair was probed first.
        assert!(matches!(world.offered(good, &first), 1 | 4), "{good}");
        world.seconds(LIFETIME / 2);
        for _ in 0..2 * LIFETIME {
            world.second();
            assert_eq!(world.offered(good, &first), 4, "+{}", world.at - NOW);
        }
    }
}

/// M B2, P8: the renewal probe passes in the second in which the offer ends.
/// The Book keeps no slot of an ended offer, so the next version sells all of
/// them again at once, and no renewal without a slot is sent.
#[test]
fn p8_a_probe_that_passes_as_the_offer_ends_sells_its_slots_again() {
    let first = endpoint(0);
    let mut world = World::new(25, 25, &[("a", &first, 4)]);
    world.seconds(20);
    let ends = world.offers[&pair("a", &first)].expires_at;
    world.endpoints.insert(first.clone(), Answers::Never);
    while world.at + 1 < ends {
        world.second();
        assert_eq!(world.offered("a", &first), 4, "+{}", world.at - NOW);
    }
    world.endpoints.insert(first.clone(), Answers::Well);
    world.seconds(3);
    assert_eq!(world.offered("a", &first), 4, "{:?}", world.withdrawn);
    assert!(world.refused.is_empty(), "{:?}", world.refused);
}

/// M P8 and T section 10.9. The previous registration and its deals are
/// reconstructed before a new pair qualifies. A different host stays silent.
#[test]
fn free_capacity_after_restart_starts_the_new_model_beside_a_silent_host() {
    let (old, slow, fresh) = (endpoint(0), endpoint(1), endpoint(2));
    let mut world = World::new(12, 12, &[("a", &old, 1)]);
    world.seconds(20);
    let stream = world.order("a", &old);
    world.request("b", &slow, 1);
    world.request("c", &fresh, 1);
    world.endpoints.insert(slow.clone(), Answers::Never);
    world.probes.clear();
    world.running.clear();
    world.claimed.clear();
    world.start_program();
    world.seconds(30);
    assert!(world.claimed.contains(&slow));
    assert!(world.passed.contains(&pair("c", &fresh)));
    assert_eq!(world.offered("c", &fresh), 1);
    assert_eq!(world.deals.get(&stream), Some(&pair("a", &old)));
    assert_eq!(world.offered("b", &slow), 0);
}

/// M P8, P3, T section 10.6: after a restart with open deals under another
/// C_local the seller offers exactly what those deals leave of it.
#[test]
fn p8_a_restart_with_open_deals_offers_the_rest_of_the_new_local_limit() {
    let endpoint = endpoint(0);
    let mut world = World::new(25, 100, &[("a", &endpoint, 100)]);
    world.seconds(60);
    let offered = |world: &World| world.offers[&pair("a", &endpoint)].slots;
    assert_eq!(offered(&world), 25);
    for _ in 0..3 {
        world.order("a", &endpoint);
    }
    world.seconds(5);
    assert_eq!((world.deals.len(), offered(&world)), (3, 22));
    world.probes.clear();
    world.running.clear();
    world.local = 45;
    world.start_program();
    world.seconds(60);
    assert_eq!((world.deals.len(), offered(&world)), (3, 42));
}
