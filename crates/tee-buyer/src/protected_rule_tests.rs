//! X6, X6.2, X11.1 and GOSH Sandbox section 5 at the buyer: what a protected offer, its
//! qualification, its request and its receipt are, each held apart from the ordinary ones.
use super::*;

const QUALIFY: &str = "/v1/sandbox/qualify";
const RECEIPT: &str = "/v1/sandbox/receipt";
const CHAT: &str = "/v1/chat/completions";

/// The seller's answer to a qualification request on the connection `binding`: the evidence with
/// the signed binding of the deal, whose registration is that of `original_sell`.
fn qualify_answer(body: &[u8], spki: [u8; 32], binding: [u8; 32]) -> Vec<u8> {
    use sandbox_records::Record as _;
    let input: serde_json::Value = serde_json::from_slice(body).unwrap();
    let challenge = hex::decode(input["challenge"].as_str().unwrap()).unwrap();
    let source = signed_upstream(&upstream(challenge.clone().try_into().unwrap()));
    let mut q = qualification(binding);
    q.seller_tls_spki_sha256 = spki;
    q.tee_profile_sha256 = admitted_fixture().profile.sha256();
    q.challenge = challenge.try_into().unwrap();
    q.registration_sha256 = registration_sha256(spki);
    q.evidence_sha256 = Sha256::digest(&source).into();
    format!(
        r#"{{"binding":{},"evidence":"{}","signature":"{}"}}"#,
        q.canonical().unwrap(),
        hex::encode(source),
        hex::encode(q.sign(&miner()).unwrap().to_bytes())
    )
    .into_bytes()
}

/// GOSH Sandbox section 5: for secure inference the buyer retains each leg's evidence identity,
/// effective reference policy, collateral validity, cutoffs, profile and actual live connection.
/// The seller leg is the registration, the TLS key and the connection with the policy that the
/// seller's verifier runs; the upstream leg is the evidence with its instance, session, key and end.
/// The qualification ends at the earlier of the two legs' cutoffs.
#[tokio::test]
async fn s5_the_accepted_qualification_retains_every_fact_of_both_legs() {
    use sandbox_records::Record as _;
    let profile = admitted_fixture();
    // The evidence ends at 110: before the listing of 200 and after the one of 105.
    for (listing_ends, ends) in [(200, 110), (105, 105)] {
        let answered = Arc::new(std::sync::Mutex::new(Vec::new()));
        let bindings = answered.clone();
        let (at, spki) = seller_with(move |path, body, spki, binding| {
            assert_eq!(path, QUALIFY);
            let answer = qualify_answer(body, spki, binding);
            bindings.lock().unwrap().push((binding, answer.clone()));
            (answer, None)
        })
        .await;
        let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
            .await
            .unwrap();
        let context = context(spki, listing_ends);
        let offer = original_offer(&profile, spki, signed_upstream(&upstream([0; 32])));
        let book = qualification(CONNECTION).book;
        let kept = evidence::qualify(&channel, &deal(spki), &book, &offer, &context)
            .await
            .unwrap();

        let (connection, answer) = answered.lock().unwrap().remove(0);
        let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
        // Each leg's evidence and its identity.
        assert_eq!(hex::encode(&kept.evidence), answer["evidence"]);
        let evidence_sha256: [u8; 32] = Sha256::digest(&kept.evidence).into();
        assert_eq!(kept.qualification.evidence_sha256, evidence_sha256);
        let registration = kept.qualification.registration_sha256;
        assert_eq!(registration, registration_sha256(spki));
        assert_eq!(kept.verified.instance_sha256, [0x33; 32]);
        assert_eq!(kept.verified.upstream_key, [0x34; 32]);
        let session = qualification(CONNECTION).upstream_session_sha256;
        assert_eq!(kept.verified.session_sha256, session);
        // The effective reference policy with the release that it admits.
        let policy = &kept.appraisal;
        assert_eq!(policy.policy_selection, [0x27; 32]);
        assert_eq!((policy.chain_time, policy.policy_effective_at), (100, 20));
        assert_eq!(policy.release_id, [0x55; 32]);
        assert_eq!(policy.measurements_sha256, [0x56; 32]);
        // The end of the collateral and the cutoff of the whole.
        assert_eq!((kept.verified.valid_until, kept.valid_until), (110, ends));
        // The profile and the connection in use.
        let digest = profile.profile.sha256();
        assert_eq!(kept.qualification.tee_profile_sha256, digest);
        assert_eq!(kept.qualification.seller_tls_spki_sha256, spki);
        assert_eq!(kept.qualification.seller_connection_sha256, connection);
        assert_eq!(channel.binding(&STREAM), Some(connection));
    }
}

/// An answer stream of one text with the usage that its provider reports.
fn stream(text: &str) -> Vec<u8> {
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":text},
        "finish_reason":"stop"}]});
    let usage = json!({"id":"x","choices":[],"usage":{"prompt_tokens":1000,
        "completion_tokens":999}});
    format!("data: {token}\n\ndata: {usage}\n\ndata: [DONE]\n\n").into_bytes()
}

/// GOSH Sandbox section 5, TM-22: the TLS success of a seller is not its protection. The same
/// seller on the same pinned TLS key answers an ordinary deal, whose request has no receipt; a
/// deal of a protected offer without a qualification sends it nothing.
#[tokio::test]
async fn tm22_plain_tls_serves_an_ordinary_deal_and_never_a_protected_one() {
    for protected in [false, true] {
        let posts = Arc::new(AtomicUsize::new(0));
        let seen = posts.clone();
        let seller = seller_with(move |path, _, _, _| {
            assert_eq!(path, CHAT);
            seen.fetch_add(1, Ordering::SeqCst);
            (stream("hi"), None)
        })
        .await;
        let (_disk, buyer, open, _) = reading_from(seller).await;
        buyer.protected.packages.lock().unwrap().clear();
        buyer.protected.required.store(false, Ordering::SeqCst);
        open.protected_deal.store(protected, Ordering::SeqCst);
        let body = json!({"model": MODEL, "messages": []});
        let (n, answer, next) = buyer.request(&open, &body).await;
        if protected {
            assert!(matches!(answer, Answer::Nothing));
            assert_eq!((n, next), (0, Some(Next::Move)));
            assert_eq!(posts.load(Ordering::SeqCst), 0, "no protected prompt");
        } else {
            assert!(matches!(answer, Answer::Tokens(..)));
            assert_eq!((n, posts.load(Ordering::SeqCst)), (1, 1));
        }
        let request = Request { stream: STREAM, n };
        let receipt = sdk::receipt(&buyer, &request).unwrap();
        assert_eq!(receipt, Receipt::NotApplicable, "TLS gives no receipt");
    }
}

/// The Book's `tee.request.closed` of request `n` with its paid `amount` and the counts of its
/// certificate.
fn closed(n: u64, amount: u128) -> crate::Event {
    let data = json!({"stream": hex::encode(STREAM), "n": n, "status": 1, "code": 0,
        "input": 10, "output": 5, "amount": amount.to_string()});
    event([2; 64], "tee.request.closed", 100, data)
}

/// A seller that streams `stream("hi")` for a request and serves the package of request 1 under
/// the connection's qualification.
async fn protected_seller() -> (String, [u8; 32]) {
    seller_with(|path, body, _, binding| match path {
        CHAT => (stream("hi"), None),
        _ if std::str::from_utf8(body).unwrap().contains("ack_sha256") => (b"{}".to_vec(), None),
        _ => {
            let q = qualification(binding);
            (package_of(&miner(), q, 1, b"evidence"), None)
        }
    })
    .await
}

/// X6: a missing promised provider receipt leaves the evidence incomplete and withholds the deal,
/// but the native settlement of the request stays the ordinary one under its own deal and number:
/// the Book's event frees the request's money as with a complete receipt.
#[tokio::test]
async fn x6_a_missing_promised_receipt_leaves_the_native_settlement_as_it_is() {
    for promised in [false, true] {
        let (_disk, buyer, open) = qualified(protected_seller().await).await;
        if promised {
            let mut route = open.route.lock().unwrap();
            let accepted = &mut route.as_mut().unwrap().1;
            accepted.receipt = Some(|_, _| true);
            accepted.verified.receipt_key = Some(vec![4; 32]);
        }
        evidence::CURRENT.with(|c| *c.borrow_mut() = vec![true; 3].into());
        let body = json!({"model": MODEL, "messages": []});
        let (n, answer, _) = buyer.request(&open, &body).await;
        assert!(matches!(answer, Answer::Tokens(..)));
        assert_eq!(n, 1);
        read_packages(&buyer).await;
        let request = Request { stream: STREAM, n };
        let receipt = sdk::receipt(&buyer, &request).unwrap();
        let incomplete = receipt == Receipt::Incomplete;
        assert_eq!(incomplete, promised, "{receipt:?}");
        assert_eq!(open.withheld.load(Ordering::SeqCst), promised);

        let view = |events| crate::View { events, now: 100 };
        let owed = |events| {
            let money = buyer.money(&open, &view(events));
            money.open.into_keys().collect::<Vec<_>>()
        };
        assert_eq!(owed(Vec::new()), [n]);
        // The settlement of another request is not this one's.
        assert_eq!(owed(vec![closed(n + 1, 7)]), [n]);
        assert_eq!(owed(vec![closed(n, 7)]), [0; 0]);
        assert_eq!(sdk::receipt(&buyer, &request).unwrap(), receipt);
    }
}

/// SEC-19: one request has a usage that its provider reports, a certificate that the seller's miner
/// signed, a payment on the chain and an observed answer. All four differ here, and the buyer
/// gives each as it is.
#[tokio::test]
async fn sec19_reported_usage_certificate_payment_and_answer_stay_apart() {
    let (_disk, buyer, open) = qualified(protected_seller().await).await;
    evidence::CURRENT.with(|c| *c.borrow_mut() = vec![true; 3].into());
    let body = json!({"model": MODEL, "messages": []});
    let (n, answer, _) = buyer.request(&open, &body).await;
    let key = ("s".to_owned(), MODEL.to_owned());
    let reply = buyer.reply(&key, open.clone(), n, answer, false).await;
    let crate::Reply::Json(200, answer) = reply else {
        panic!("no collected answer");
    };
    // The observed result and the provider's own claim.
    assert_eq!(answer["choices"][0]["message"]["content"], "hi");
    let usage = json!({"prompt_tokens": 1000, "completion_tokens": 999});
    assert_eq!(answer["usage"], usage);
    // The certificate in the kept package.
    read_packages(&buyer).await;
    let request = Request { stream: STREAM, n };
    let Receipt::Kept(package) = sdk::receipt(&buyer, &request).unwrap() else {
        panic!("no kept package");
    };
    let native = evidence::package(&package).unwrap().native_receipt;
    let native: serde_json::Value = serde_json::from_slice(&native).unwrap();
    let payload = STANDARD
        .decode(native["payload"].as_str().unwrap())
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    let signed = open.deal.certificate(n, &payload["certificate"]).unwrap();
    assert_eq!(
        signed.usage,
        [
            tee_market_api::LineCount { line: 0, count: 10 },
            tee_market_api::LineCount { line: 4, count: 5 }
        ]
    );
    // The payment is what left the deal's native balance: neither count changes it.
    let paid = 777;
    let mut money = buyer.money(
        &open,
        &crate::View {
            events: vec![closed(n, paid)],
            now: 100,
        },
    );
    money.balance = tee_market_api::economics::invoice_keep() + 10_000 - paid;
    assert_eq!(money.free(), 10_000 - 777);
}

/// A wallet that shows one market and refuses each send, which it records.
struct Market {
    events: Vec<crate::Event>,
    now: u64,
    sent: std::sync::Mutex<Vec<([u8; 64], String)>>,
}

#[async_trait::async_trait]
impl Wallet for Market {
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, _: Vec<u8>, _: u128) -> crate::Sent {
        self.sent.lock().unwrap().push((to, method.to_owned()));
        crate::Sent::Refused
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn events(&self) -> (Vec<crate::Event>, u64) {
        (self.events.clone(), self.now)
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        Quiet.network_id()
    }
    fn verifier_code(&self, hash: &[u8; 32]) -> Option<Arc<[u8]>> {
        Quiet.verifier_code(hash)
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
    }
}

const PARAMETERS: [u8; 64] = [6; 64];

/// The market with the protected offer of the seller wallet [3; 64], whose evidence is the recorded
/// one of the release's profile, and the model of that offer.
async fn protected_market() -> (Market, String) {
    use crate::evidence_bridge_tests::{evidence, CAPTURED_AT, ENDPOINT, MODEL as TEE_MODEL};
    let listed = Listed::new().await;
    let profile = tee_confidential_verify::release_profile(ENDPOINT, TEE_MODEL).unwrap();
    let mut sell = original_sell(&profile, [0x71; 32], evidence());
    sell.registration.issued_at = CAPTURED_AT - 100;
    sell.registration.expires_at = CAPTURED_AT + 86_400;
    sell.signed_at = CAPTURED_AT - 50;
    sell.expires_at = CAPTURED_AT + 3_600;
    let stored = stored_event(&sell);
    let mut events = listed.events.clone();
    for event in &mut events {
        event.block_time = CAPTURED_AT - 40;
        let data = &mut event.data;
        match &event.name[..] {
            "tee.registration_v2" => {
                data["tls_spki_sha256"] = stored["tls_spki_sha256"].clone();
                data["issued_at"] = json!(sell.registration.issued_at);
                data["expires_at"] = json!(sell.registration.expires_at);
            }
            "tee.offer.stored" => *data = stored.clone(),
            _ => {}
        }
    }
    let market = json!({"commission_bp":50});
    let tuning = json!({"rank_window_s":1800,"recovery_share_percent":5,
        "pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5}});
    for (name, value) in [("market", market), ("tuning", tuning)] {
        let data = json!({ name: value });
        let name = format!("tee.params.{name}");
        events.push(event(PARAMETERS, &name, CAPTURED_AT - 40, data));
    }
    let market = Market {
        events,
        now: CAPTURED_AT,
        sent: Default::default(),
    };
    (market, TEE_MODEL.to_owned())
}

/// GOSH Sandbox section 5, X6: a protected answer without its complete receipt is no successful TEE
/// claim, and a call whose answer began goes out once. The seller of the session's deal streams a
/// whole answer and then serves no complete package, while another protected offer can be ordered:
/// the call is posted once and orders nothing. Only the application's next call, which the withheld
/// deal does not take, orders the other seller.
#[tokio::test]
async fn s5_an_answered_protected_call_is_never_sent_again() {
    let (market, model) = protected_market().await;
    let market = Arc::new(market);
    let posts = Arc::new(AtomicUsize::new(0));
    let seen = posts.clone();
    let (at, spki) = seller_with(move |path, _, _, _| {
        if path == CHAT {
            seen.fetch_add(1, Ordering::SeqCst);
            return (stream("hi"), None);
        }
        assert_eq!(path, RECEIPT);
        (valid()[1..].to_vec(), None)
    })
    .await;
    let disk = tempfile::tempdir().unwrap();
    let fees = tee_seller::Fees {
        rent_per_day: 1,
        payout: 1,
        invoice_report: 0,
        work: 1,
        deploy: 1,
    };
    let buyer = Buyer::start(
        market.clone(),
        [7; 64],
        PARAMETERS,
        tee_seller::k1::PackageIds::fresh([7; 352]),
        [8; 32],
        fees,
        disk.path().into(),
    )
    .await;
    buyer.require_protected(true);
    buyer.recovered.store(true, Ordering::SeqCst);
    buyer.read().await;

    // The session's open deal with the first seller, qualified on its connection.
    let first = deal(spki);
    let mut terms = STREAM.to_vec();
    terms.resize(256, 0);
    terms.extend(first.miner);
    terms.extend(spki);
    terms.resize(352, 0);
    terms.push(32);
    terms.extend([9; 32]);
    let kept = Kept {
        keys: first.keys.clone(),
        session: "s".into(),
        model: model.clone(),
        stream: Some(STREAM),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let open = buyer.open(terms, one_row([1, 0, 1], 128), buyer.book(&model), kept);
    *open.at.lock().unwrap() = at.clone();
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    let q = qualification(channel.binding(&STREAM).unwrap());
    *open.route.lock().unwrap() = Some((channel, accepted_with(q, b"evidence")));
    let offer = original_offer(&admitted_fixture(), spki, b"evidence".to_vec());
    *open.protected_offer.lock().unwrap() = Some(offer);
    let session = ("s".to_owned(), model.clone());
    buyer.sessions.lock().unwrap().insert(session, open.clone());

    let orders = || {
        let sent = market.sent.lock().unwrap();
        let orders = sent.iter().filter(|(_, method)| method == "market.order");
        orders.map(|(to, _)| *to).collect::<Vec<_>>()
    };
    let body = json!({"model": model, "messages": [], "session_id": "s"});
    evidence::CURRENT.with(|c| *c.borrow_mut() = vec![true; 3].into());
    let reply = buyer.chat(body.clone(), None).await;
    let crate::Reply::Json(200, answer) = reply else {
        panic!("no collected answer");
    };
    assert_eq!(answer["choices"][0]["message"]["content"], "hi");
    read_packages(&buyer).await;
    let request = Request {
        stream: STREAM,
        n: 1,
    };
    let receipt = sdk::receipt(&buyer, &request).unwrap();
    assert_eq!(receipt, Receipt::Incomplete);
    assert_eq!(posts.load(Ordering::SeqCst), 1);
    assert_eq!(orders(), [[0; 64]; 0], "no retry after a token");

    // The other seller was eligible all the time.
    evidence::CURRENT.with(|c| c.borrow_mut().clear());
    buyer.chat(body, None).await;
    assert_eq!(orders(), [buyer.book(&model)]);
    assert_eq!(posts.load(Ordering::SeqCst), 1);
}
