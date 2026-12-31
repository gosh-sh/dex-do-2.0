//! What the client requires of the daughter's session answers, of the proved inference wallet and
//! of the recovery capsule before it signs or gives a wallet to fund.

use super::*;
use crate::capsule;

/// The daughter's answer to a request, given its path, its body and the honest answer.
type Rewrite = Box<dyn Fn(&str, &[u8], Vec<u8>) -> Vec<u8> + Send>;

/// The supervisor double behind answers that a test rewrites; `reads` names each evidence read.
struct Rewriting {
    honest: Arc<Opens>,
    live: Mutex<Option<Vec<u8>>>,
    rewrite: Mutex<Rewrite>,
    reads: Mutex<Vec<String>>,
}

struct Rewritten(Box<dyn Exchange>, Arc<Rewriting>);

#[async_trait]
impl Connector for Arc<Rewriting> {
    async fn open(&self, origin: &Origin, key: &SigningKey) -> crate::Result<Box<dyn Exchange>> {
        let honest = self.honest.open(origin, key).await?;
        Ok(Box::new(Rewritten(honest, self.clone())))
    }
}

#[async_trait]
impl Exchange for Rewritten {
    fn spki_sha256(&self) -> [u8; 32] {
        self.0.spki_sha256()
    }
    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> crate::Result<u16> {
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if let Some(opening) = request["opening"].as_str() {
            let generation = request["generation"].as_str().unwrap();
            let read = format!("{opening} {generation}");
            self.1.reads.lock().unwrap().push(read);
            if opening == "live" {
                sink(self.1.live.lock().unwrap().as_ref().unwrap());
                return Ok(200);
            }
        }
        let mut answer = Vec::new();
        let mut kept = |chunk: &[u8]| answer.extend_from_slice(chunk);
        let status = self
            .0
            .request(method, path, headers, body.clone(), &mut kept)
            .await?;
        sink(&(self.1.rewrite.lock().unwrap())(path, &body, answer));
        Ok(status)
    }
}

/// A client whose order is delivered, over answers that the test may rewrite.
async fn delivered() -> (Client<Arc<FakeChain>>, Arc<Rewriting>, Arc<Mutex<Seen>>) {
    let (mut client, chain, seen, opens) = client(Submission::Accepted, envd_answers());
    let w = world();
    chain.state.lock().unwrap().visible = [created(&w.order), vec![w.delivered()]].concat();
    let rewriting = Arc::new(Rewriting {
        honest: opens,
        live: Mutex::default(),
        rewrite: Mutex::new(Box::new(|_, _, answer| answer)),
        reads: Mutex::default(),
    });
    client.connector = Arc::new(rewriting.clone());
    (client, rewriting, seen)
}

/// The Access signatures that the daughter got.
fn signed(seen: &Mutex<Seen>) -> usize {
    let seen = seen.lock().unwrap();
    let submits = seen.requests.iter();
    submits.filter(|r| r.3.starts_with(b"{\"access\":")).count()
}

fn object(members: &[(String, String)]) -> Vec<u8> {
    let members: Vec<_> = members
        .iter()
        .map(|(name, value)| format!(r#""{name}":{value}"#))
        .collect();
    format!("{{{}}}", members.join(",")).into_bytes()
}

/// Extensions X12.1: the first session answer is exactly its seven members. With one less, one
/// twice or one more nothing of the evidence is read and no Access is signed.
#[tokio::test]
async fn the_session_answer_has_exactly_its_seven_members() {
    let (client, daughter, seen) = delivered().await;
    let order = prepared();
    let honest = Arc::new(Mutex::new(Vec::new()));
    let kept = honest.clone();
    *daughter.rewrite.lock().unwrap() = Box::new(move |_, request, answer| {
        if request.starts_with(b"{\"delivery_sha256\":") {
            *kept.lock().unwrap() = answer.clone();
        }
        answer
    });
    assert!(client.connect(&order, &key(ACCESS)).await.is_ok());
    assert_eq!(signed(&seen), 1);
    assert_eq!(*daughter.reads.lock().unwrap(), ["delivery 0"]);

    let answer = honest.lock().unwrap().clone();
    let parsed: BTreeMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_slice(&answer).unwrap();
    let members: Vec<_> = parsed
        .into_iter()
        .map(|(name, value)| (name, value.get().to_owned()))
        .collect();
    let names: Vec<_> = members.iter().map(|m| m.0.as_str()).collect();
    let written = [
        "access",
        "certificate",
        "current_binding_sha256",
        "current_generation",
        "delivery",
        "evidence_sha256",
        "live_sha256",
    ];
    assert_eq!(names, written);
    assert_eq!(object(&members), answer);
    let mut bad = Vec::new();
    for at in 0..members.len() {
        let mut missing = members.clone();
        missing.remove(at);
        let mut twice = members.clone();
        twice.insert(at, members[at].clone());
        bad.extend([missing, twice]);
    }
    for (at, name) in [(0, "a"), (members.len(), "z")] {
        let mut more = members.clone();
        more.insert(at, (name.into(), r#""1""#.into()));
        bad.push(more);
    }
    for members in bad {
        let answer = object(&members);
        *daughter.rewrite.lock().unwrap() = Box::new(move |_, request, honest| {
            // The live hash is that of this connection's own opening.
            let Some(live) = request
                .starts_with(b"{\"delivery_sha256\":")
                .then(|| serde_json::from_slice::<serde_json::Value>(&honest).unwrap())
            else {
                return honest;
            };
            let mut answer = String::from_utf8(answer.clone()).unwrap();
            if let Some(at) = answer.find(r#""live_sha256":""#) {
                let at = at + 15;
                answer.replace_range(at..at + 64, live["live_sha256"].as_str().unwrap());
            }
            answer.into_bytes()
        });
        assert_eq!(
            client.connect(&order, &key(ACCESS)).await.err(),
            Some(Error::Unverified("session response"))
        );
        assert_eq!(signed(&seen), 1);
        assert_eq!(daughter.reads.lock().unwrap().len(), 1);
    }
}

/// Extensions X12.1: the client reads the live opening again exactly when the answer commits
/// another one than it kept from `/attest`, once and under the current generation, and it checks
/// the bytes that it read.
#[tokio::test]
async fn another_live_opening_is_read_once_and_checked_itself() {
    let (client, daughter, seen) = delivered().await;
    let order = prepared();
    let other = opening(&world().delivery.manifest, sbc3::STAGE_SESSION, [0x45; 32]);
    let named = hex::encode(other.sha256());
    *daughter.live.lock().unwrap() = Some(other.to_canonical());
    *daughter.rewrite.lock().unwrap() = Box::new(move |_, request, answer| {
        if !request.starts_with(b"{\"delivery_sha256\":") {
            return answer;
        }
        let mut answer = String::from_utf8(answer).unwrap();
        let at = answer.find(r#""live_sha256":""#).unwrap() + 15;
        answer.replace_range(at..at + 64, &named);
        answer.into_bytes()
    });
    let refused = client.connect(&order, &key(ACCESS)).await.err();
    assert_eq!(refused, Some(Error::Unverified("session live opening")));
    assert_eq!(*daughter.reads.lock().unwrap(), ["delivery 0", "live 0"]);
    // Bytes that are no opening are refused at the read itself.
    *daughter.live.lock().unwrap() = Some(b"{}".to_vec());
    let refused = client.connect(&order, &key(ACCESS)).await.err();
    assert_eq!(refused, Some(Error::Unverified("evidence read")));
    assert_eq!(signed(&seen), 0);
    // Without the other name the kept opening serves and nothing is read again.
    *daughter.rewrite.lock().unwrap() = Box::new(|_, _, answer| answer);
    assert!(client.connect(&order, &key(ACCESS)).await.is_ok());
    assert_eq!(daughter.reads.lock().unwrap().len(), 5);
    assert_eq!(signed(&seen), 1);
}

/// GOSH Sandbox §5 and Acceptance A13: the customer gets a wallet to fund only when the chain
/// proves the Init of the wallet of the Session's key and the evidence names exactly this Init.
/// Otherwise no Access is signed and no capsule is given.
#[tokio::test]
async fn an_unproved_inference_wallet_gets_no_access_and_no_capsule() {
    let seed = [0x33; 32];
    let prepared = prepare(&release(), &inference_request()).unwrap();
    let buyer = tee_seller::daughter_chain::session_wallet_id(&prepared.payer, &prepared.address);
    let r = release();
    let wallet = sbc3::wallet(&r.network, &r.market_package_vector, &buyer).unwrap();
    let init = |key, block| wallet_init(&wallet, &key, block);
    let at = Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 4,
    };
    let order = prepare(&r, &inference_request()).unwrap();
    let sealed = capsule::seal(&recovery_key(), &r.network, &order.address, &seed).unwrap();
    let w = withheld::inference_world(&seed, &sealed, at);
    let events = [created(&order), vec![w.delivered()]].concat();
    let (mut client, chain, seen, _) = client_of(w, Submission::Accepted, envd_answers());
    chain.state.lock().unwrap().visible = events;
    seen.lock().unwrap().capsule = Some(sealed);
    for (name, proved) in [
        ("absent", vec![]),
        (
            "another transaction",
            vec![(wallet, vec![init(buyer, 0xb2)])],
        ),
        ("another key", vec![(wallet, vec![init(public(9), 0xb1)])]),
        (
            "another wallet",
            vec![(customer_wallet(), vec![init(buyer, 0xb1)])],
        ),
    ] {
        chain.state.lock().unwrap().module_more = proved;
        let refused = client.connect(&order, &key(ACCESS)).await.err();
        let expected = Error::Unverified("buyer wallet init");
        assert_eq!(refused, Some(expected), "{name}");
        assert_eq!(signed(&seen), 0, "{name}");
        // A new client, whose earlier reads hold no row of the wallet.
        client.proved = Default::default();
    }
    chain.state.lock().unwrap().module_more = vec![(wallet, vec![init(buyer, 0xb1)])];
    let sandbox = client.connect(&order, &key(ACCESS)).await.unwrap();
    assert_eq!(signed(&seen), 1);
    let recovered = sandbox.recover(&r, &RECOVERY_SECRET).unwrap();
    assert_eq!((recovered.wallet, *recovered.seed), (wallet, seed));
}

/// Interfaces §4.3, T §10.11: HPKE base mode of RFC 9180 with DHKEM(X25519, HKDF-SHA256),
/// HKDF-SHA256, ChaCha20-Poly1305 and an empty info; the capsule is enc[32] || ciphertext[48]. The
/// capsules were sealed by another implementation, checked against RFC 9180 A.2.1, for this
/// recovery key, network 01.., order 02.., the seed 33.. and the ephemeral key 3b...
#[test]
fn a_capsule_of_another_hpke_implementation_opens() {
    const ENC: &str = "437f462c58a8964fa718164019ee3dcaab6023db339c857ecd2a31a56b89d54e";
    let capsule = |sealed: &str| -> [u8; 80] {
        let bytes = hex::decode(format!("{ENC}{sealed}")).unwrap();
        bytes.try_into().unwrap()
    };
    let open = |c: &[u8; 80]| capsule::open(&RECOVERY_SECRET, &[1; 32], &[2; 64], c);
    let sealed = capsule(
        "655a7f9119aeac6530cb49eeccdb525dfd2c04dc38f9dbdcf12b7e2a2ae4d869555a4e93f8a2f3226f7eb10bff13565d",
    );
    assert_eq!(open(&sealed).as_deref(), Some(&[0x33; 32]));
    // The same seed under the info "x", and with AES-256-GCM.
    for other in [
        "ca034534a14bb7bf1ded5258cb00734accc886c79f45a17ccfe9708123418881d46b1dbebee7e26dd8023c8d5857db47",
        "d9d21565e32b0f3ca2b7871f79455c6b96afeec2810e4fa2060d4036355623e2d903e2062dce4b2d97fe06d8e52f5b96",
    ] {
        assert_eq!(open(&capsule(other)), None);
    }
    let mut ciphertext_first = [0; 80];
    ciphertext_first[..48].copy_from_slice(&sealed[32..]);
    ciphertext_first[48..].copy_from_slice(&sealed[..32]);
    assert_eq!(open(&ciphertext_first), None);
    // The member is the lowercase hex of these bytes.
    let answer = |capsule: &str| {
        let token = "11".repeat(32);
        let body = format!(r#"{{"access_token":"{token}","recovery_capsule":"{capsule}"}}"#);
        session::token(body.as_bytes(), true)
    };
    let text = hex::encode(sealed);
    assert_eq!(answer(&text), Ok(([0x11; 32], Some(sealed))));
    assert!(answer(&text.to_uppercase()).is_err());
}

/// Interfaces §2 OrderInit: the init data of the order is this text, each requested value under
/// its own name.
#[test]
fn the_init_data_of_an_order_is_the_written_text() {
    let mut seller = [0x52; 64];
    seller[63] = 0x53;
    let wanted = Request {
        profile: Profile {
            vcpu: 3,
            ram_mib: 4097,
            disk_mib: 20481,
        },
        seconds: 61,
        price_per_second: 7,
        seller_wallet: seller,
        ..request()
    };
    let mut release = release();
    release.network = [0x0a; 32];
    release.market_package_vector = core::array::from_fn(|i| 0x10 + (i / 32) as u8).into();
    let vector: String = (0x10..0x1b)
        .map(|b| format!("{b:02x}").repeat(32))
        .collect();
    let text = format!(
        concat!(
            r#"{{"market_package_vector":"{}","network":"{}","terms":{{"access_key":"{}","#,
            r#""byop":false,"customer_pubkey":"{}","inference":false,"#,
            r#""price_per_second":"7","#,
            r#""profile":{{"disk_mib":"20481","ram_mib":"4097","vcpu":"3"}},"#,
            r#""referral_policy":{{"covered":false}},"seconds":"61","seller_wallet":"{}53"}}}}"#
        ),
        vector,
        "0a".repeat(32),
        hex::encode(public(ACCESS)),
        hex::encode(public(CUSTOMER)),
        "52".repeat(63)
    );
    let order = prepare(&release, &wanted).unwrap();
    let expected = format!(
        r#"{{"domain":"{}","funding_wallet":{},"order":{}}}"#,
        sandbox_records::OrderInitV2::DOMAIN,
        String::from_utf8(funding_wallet().to_canonical()).unwrap(),
        text
    );
    assert_eq!(String::from_utf8(order.init_bytes).unwrap(), expected);
}
