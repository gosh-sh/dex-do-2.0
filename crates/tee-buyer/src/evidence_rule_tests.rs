//! X6, X6.2: what a protected request carries, and when a deal takes new work.
use super::*;
use tokio::sync::Notify;

/// X6: "The buyer sends accepted H(Qualification) in Tee-Qualification with its
/// native authenticated G2 request and existing Tee-Request number." Without a
/// qualification nothing goes out and no number is used; the same deal is
/// served again once it is qualified.
#[tokio::test]
async fn x6_a_requalified_deal_sends_its_accepted_qualification_beside_the_native_request() {
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
    let event = format!("data: {token}\n\n").into_bytes();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let posts = seen.clone();
    let at = seller_seeing(move |headers, path, _, _, _| {
        posts
            .lock()
            .unwrap()
            .push((path.to_owned(), headers.clone()));
        (200, event.clone(), None)
    })
    .await;
    let (_disk, buyer, open, spki) = reading_from(at).await;
    let offer = original_offer(&admitted_fixture(), spki, b"evidence".to_vec());
    *open.protected_offer.lock().unwrap() = Some(offer);
    let body = json!({"model": MODEL, "messages": []});
    let (n, answer, next) = buyer.request(&open, &body).await;
    assert!(matches!(answer, Answer::Nothing));
    assert_eq!((n, next, open.next()), (0, Some(Next::Move), 1));
    assert!(seen.lock().unwrap().is_empty(), "nothing went out");

    let at = open.at.lock().unwrap().clone();
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    let q = qualification(channel.binding(&STREAM).unwrap());
    let accepted = accepted_with(q.clone(), b"evidence");
    *open.route.lock().unwrap() = Some((channel, accepted));
    evidence::CURRENT.with(|c| *c.borrow_mut() = vec![true; 3].into());
    let (n, answer, _) = buyer.request(&open, &body).await;
    assert!(matches!(answer, Answer::Tokens(..)));
    assert_eq!((n, open.next()), (1, 2));
    let seen = seen.lock().unwrap();
    let [(path, headers)] = &seen[..] else {
        panic!("{} requests", seen.len())
    };
    assert_eq!(path, "/v1/chat/completions");
    let q = accepted_with(q, b"evidence").qualification;
    let hash = Sha256::digest(q.canonical().unwrap().as_bytes());
    let g2 = [b"tee-market/v1/request\0".as_slice(), &STREAM].concat();
    let key = &open.deal.keys.sign;
    for (name, value) in [
        ("tee-qualification", hex::encode(hash)),
        ("tee-request", "1".into()),
        ("tee-deal", hex::encode(STREAM)),
        (
            "tee-sig",
            hex::encode(key.sign(&Sha256::digest(g2)).to_bytes()),
        ),
    ] {
        assert_eq!(headers[name], value.as_str(), "{name}");
    }
}

/// X6.2: "reject oversized length before allocating": an answer that announces
/// one byte above the limit is refused from its length alone, while none of its
/// body has come; one at the limit is waited for.
#[tokio::test]
async fn x6_2_an_oversized_announced_length_is_refused_before_the_body() {
    for (length, refused) in [(PACKAGE_BOUND + 1, true), (PACKAGE_BOUND, false)] {
        let disk = tempfile::tempdir().unwrap();
        let (at, spki) = seller(Vec::new(), Some(length)).await;
        let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
            .await
            .unwrap();
        let (deal, accepted) = (deal(spki), accepted());
        let read = evidence::retrieve(&channel, &deal, N, &accepted, disk.path());
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), read).await;
        assert_eq!(outcome.is_ok(), refused, "{length}");
        if let Ok(outcome) = outcome {
            assert_eq!(outcome.unwrap(), Outcome::Incomplete);
        }
        assert!(!evidence::custody_file(disk.path(), &STREAM, N).exists());
    }
}

/// X6: "Qualification request {deal:A64,book:A64,provider:canonical HTTPS
/// endpoint ASCII (T §4),model:ASCII,challenge:X32}": its canonical text with
/// a different value in every member, written out here.
#[test]
fn x6_the_qualification_request_is_its_exact_canonical_text() {
    let deal = deal([0; 32]);
    let expected = format!(
        r#"{{"book":"{}","challenge":"{}","deal":"{}","model":"{MODEL}","provider":"https://api.example.com/v1"}}"#,
        "03".repeat(64),
        "0b".repeat(32),
        hex::encode(STREAM)
    );
    let text = evidence::qualify_body(&deal, &[3; 64], "https://api.example.com/v1", &[0x0b; 32]);
    assert_eq!(text, expected);
}

/// X6.2: both bounds are inclusive: a native envelope of exactly 65,536 bytes
/// and a canonical package of exactly 2,097,152 bytes are verified; one byte
/// more of the envelope, or one more evidence byte, is refused.
#[test]
fn x6_2_an_envelope_and_a_package_at_their_exact_bounds_are_verified() {
    let deal = deal([5; 32]);
    for (length, verified) in [(65_536, true), (65_537, false)] {
        let mut native = native_receipt(&miner(), N);
        native.resize(length, b' ');
        let q = qualification(CONNECTION);
        let package = package_with_native(&miner(), q, N, b"evidence", native);
        let held = evidence::verified(&package, &deal, N, &accepted());
        assert_eq!(held, verified, "{length}");
    }
    let sized = |n: u64, evidence: &[u8]| {
        let native = native_receipt(&miner(), n);
        package_with_native(&miner(), qualification(CONNECTION), n, evidence, native)
    };
    // Evidence takes two digits a byte; the request number sets the parity.
    let n = [N, N * 10 + 1]
        .into_iter()
        .find(|n| (2_097_152 - sized(*n, b"").len()) % 2 == 0)
        .unwrap();
    let room = (2_097_152 - sized(n, b"").len()) / 2;
    for (extra, verified) in [(0, true), (1, false)] {
        let evidence = vec![0x37; room + extra];
        let package = sized(n, &evidence);
        assert_eq!(package.len(), 2_097_152 + 2 * extra);
        let accepted = accepted_with(qualification(CONNECTION), &evidence);
        assert_eq!(evidence::verified(&package, &deal, n, &accepted), verified);
    }
}

/// X6.2: an admitted profile's own package bound below 2 MiB is the one that
/// refuses: a package of exactly that size is kept, one byte above it is not.
#[tokio::test]
async fn x6_2_the_smaller_bound_of_the_profile_refuses_the_package() {
    for (bound, outcome) in [
        (valid().len(), Outcome::Kept),
        (valid().len() - 1, Outcome::Incomplete),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let (at, spki) = seller(valid(), None).await;
        let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
            .await
            .unwrap();
        let (deal, mut accepted) = (deal(spki), accepted());
        accepted.package_bytes = bound;
        assert_eq!(
            evidence::verified(&valid(), &deal, N, &accepted),
            outcome == Outcome::Kept
        );
        let read = evidence::retrieve(&channel, &deal, N, &accepted, disk.path()).await;
        assert_eq!(read.unwrap(), outcome);
        let file = evidence::custody_file(disk.path(), &STREAM, N);
        assert_eq!(file.exists(), bound == valid().len());
    }
}

/// X6.2: "acknowledge only after complete verified retention": an altered
/// package and a store that fails twice get no acknowledgement; when the one of
/// a good package arrives, the custody file already holds its exact bytes.
#[tokio::test]
async fn x6_2_the_acknowledgement_goes_only_after_the_package_is_stored() {
    let mut altered = valid();
    altered.pop();
    for (package, failing, acknowledged) in
        [(altered, 0, false), (valid(), 2, false), (valid(), 0, true)]
    {
        let disk = tempfile::tempdir().unwrap();
        let file = evidence::custody_file(disk.path(), &STREAM, N);
        let acks = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (seen, stored) = (acks.clone(), file.clone());
        let (at, spki) = seller_with(move |_, body, _, _| {
            if !std::str::from_utf8(body).unwrap().contains("ack_sha256") {
                return (package.clone(), None);
            }
            let kept = std::fs::read(&stored).ok();
            seen.lock().unwrap().push((body.to_vec(), kept));
            (b"{}".to_vec(), None)
        })
        .await;
        let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
            .await
            .unwrap();
        evidence::FAILING_STORES.with(|f| f.set(failing));
        let _ = evidence::retrieve(&channel, &deal(spki), N, &accepted(), disk.path()).await;
        let expected = acknowledged.then(|| {
            let hash = hex::encode(Sha256::digest(valid()));
            let ack = format!(
                r#"{{"ack_sha256":"{hash}","deal":"{}","request":"{N}"}}"#,
                hex::encode(STREAM)
            );
            (ack.into_bytes(), Some(valid()))
        });
        assert_eq!(*acks.lock().unwrap(), Vec::from_iter(expected));
    }
}

/// X6: with a profile that promises a provider receipt the package is verified
/// only with the exact receipt of this answer: a changed, an absent or a
/// foreign one is refused, also under the miner's own signature.
#[test]
fn x6_a_promised_provider_receipt_is_verified_in_the_package() {
    let mut accepted = accepted();
    accepted.verified.receipt_key = Some(vec![1]);
    // The provider's receipt names the response that the core delivered.
    accepted.receipt = Some(|receipt, context| {
        context.core.response.is_some_and(|response| {
            receipt == [b"signed for ".as_slice(), response.as_slice()].concat()
        })
    });
    let genuine = [b"signed for ".as_slice(), &[11; 32]].concat();
    let foreign = [b"signed for ".as_slice(), &[12; 32]].concat();
    let with = |receipt: Option<Vec<u8>>, digest: Option<[u8; 32]>| {
        let mut package = evidence::package(&valid()).unwrap();
        package.protected.provider_receipt_sha256 = digest;
        package.provider_receipt = receipt;
        let signature = miner().sign(&package.protected.sha256());
        package.signature = hex::encode(signature.to_bytes());
        package.canonical()
    };
    let digest = |bytes: &[u8]| Some(<[u8; 32]>::from(Sha256::digest(bytes)));
    let mut changed = genuine.clone();
    changed[0] ^= 1;
    for (receipt, hash, verified) in [
        (Some(genuine.clone()), digest(&genuine), true),
        (Some(changed.clone()), digest(&changed), false),
        (Some(changed), digest(&genuine), false),
        (Some(foreign.clone()), digest(&foreign), false),
        (None, None, false),
    ] {
        let held = with(receipt, hash)
            .is_some_and(|package| evidence::verified(&package, &deal([5; 32]), N, &accepted));
        assert_eq!(held, verified);
    }
}

/// The wallet of a buyer whose chain shows `0` and which sends nothing.
struct Settled(Vec<crate::Event>, Arc<AtomicUsize>);

#[async_trait::async_trait]
impl Wallet for Settled {
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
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
    async fn account_data(&self, _: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn deploy(&self) {}
    async fn send(&self, _: [u8; 64], _: &str, _: Vec<u8>, _: u128) -> crate::Sent {
        self.1.fetch_add(1, Ordering::SeqCst);
        crate::Sent::Refused
    }
    async fn balance(&self, _: [u8; 64]) -> Option<u128> {
        None
    }
    async fn events(&self) -> (Vec<crate::Event>, u64) {
        tokio::task::yield_now().await;
        (self.0.clone(), 1)
    }
}

/// X6.2, GOSH Sandbox section 5: the native settlement is not the receipt. The
/// answer streams to its end while its evidence read hangs, and the chain's
/// `tee.request.closed` settles the request; its receipt stays pending while no
/// package came and is incomplete, never kept, after an altered one. The call
/// went out once and nothing was ordered.
#[tokio::test]
async fn x6_2_a_settled_request_without_its_package_is_never_a_kept_receipt() {
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
    let written = format!("data: {token}\n\ndata: [DONE]\n\n").into_bytes();
    let mut altered = valid();
    altered.pop();
    for (package, outcome) in [
        (None, Receipt::Pending),
        (Some(altered), Receipt::Incomplete),
    ] {
        let closed = crate::Event {
            chain_order: String::new(),
            id: vec![1],
            source: [2; 64],
            name: "tee.request.closed".into(),
            data: json!({"stream":hex::encode(STREAM),"n":1,"status":1,"code":200,
                "seller_wallet":hex::encode([3; 64]),"amount":"0"}),
            block_time: 1,
        };
        let (posts, reads) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
        let (posted, read, answer) = (posts.clone(), reads.clone(), written.clone());
        let held = package.is_none();
        let at = seller_with(move |path, _, _, _| {
            if path == "/v1/chat/completions" {
                posted.fetch_add(1, Ordering::SeqCst);
                return (answer.clone(), None);
            }
            read.notify_one();
            match &package {
                Some(package) => (package.clone(), None),
                None => (Vec::new(), Some(1000)),
            }
        })
        .await;
        let sends = Arc::new(AtomicUsize::new(0));
        let wallet = Settled(vec![closed], sends.clone());
        let (_disk, buyer, open, spki) = reading_on(Arc::new(wallet), at).await;
        buyer.protected.packages.lock().unwrap().clear();
        let at = open.at.lock().unwrap().clone();
        let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
            .await
            .unwrap();
        let q = qualification(channel.binding(&STREAM).unwrap());
        *open.route.lock().unwrap() = Some((channel, accepted_with(q, b"evidence")));
        let offer = original_offer(&admitted_fixture(), spki, b"evidence".to_vec());
        *open.protected_offer.lock().unwrap() = Some(offer);
        let key = ("s".to_owned(), MODEL.to_owned());
        buyer.sessions.lock().unwrap().insert(key, open.clone());
        evidence::CURRENT.with(|c| *c.borrow_mut() = vec![true; 9].into());
        let body = json!({"model":MODEL,"messages":[],"stream":true,"session_id":"s"});
        let (sent, reply) = buyer
            .chat_as(body, None, false, None, &Default::default())
            .await;
        assert_eq!(sent, Some((STREAM, 1)));
        let crate::Reply::Stream(mut head, rest) = reply else {
            panic!("{reply:?}")
        };
        let mut retrieval = tokio::task::JoinSet::new();
        buyer.retrieve(&mut retrieval);
        head.extend_from_slice(&rest.bytes().await.unwrap());
        assert_eq!(head, written);
        reads.notified().await;
        if held {
            assert!(retrieval.try_join_next().is_none(), "the read hangs");
        } else {
            retrieval.join_next().await.unwrap().unwrap();
        }
        assert_eq!(open.open.lock().unwrap().len(), 1);
        let view = buyer.read().await;
        assert!(buyer.money(&open, &view).open.is_empty(), "settled");
        let request = Request {
            stream: STREAM,
            n: 1,
        };
        assert_eq!(sdk::receipt(&buyer, &request).unwrap(), outcome);
        assert_eq!(open.withheld.load(Ordering::SeqCst), !held);
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        assert_eq!(sends.load(Ordering::SeqCst), 0);
    }
}
