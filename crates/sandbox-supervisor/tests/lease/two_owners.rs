//! Two daughters of two owners at once: what one owner signs, holds or loses opens his own
//! daughter and nothing at the other (GOSH Sandbox §1; Security Protocol S5; test canon SEC-12).

use super::*;

/// One owner's order with keys that no other owner has.
struct Owner {
    order: A64,
    seller: A64,
    customer: SigningKey,
    access: SigningKey,
    parent: SigningKey,
    allocation: SigningKey,
}

impl Owner {
    fn new(seed: u8) -> Self {
        Self {
            order: [seed; 64],
            seller: [seed + 1; 64],
            customer: key(seed + 2),
            access: key(seed + 3),
            parent: key(seed + 4),
            allocation: key(seed + 5),
        }
    }
    fn terms(&self) -> Terms {
        Terms {
            customer_pubkey: self.customer.verifying_key().to_bytes(),
            access_key: self.access.verifying_key().to_bytes(),
            seller_wallet: self.seller,
            ..terms()
        }
    }
    fn boot(&self) -> Boot {
        Boot {
            key: BootKey::AssignmentPubkey(self.allocation.verifying_key().to_bytes()),
            ..boot()
        }
    }
    fn registration(&self) -> [u8; sbc3::REGISTRATION_LEN] {
        let mut registration = [0; sbc3::REGISTRATION_LEN];
        registration[..32].copy_from_slice(&self.parent.verifying_key().to_bytes());
        registration
    }
}

/// The chain with one owner's order.
struct OwnChain {
    owner: Arc<Owner>,
    committed: Mutex<Option<CommittedDelivery>>,
}

#[async_trait]
impl Chain for OwnChain {
    async fn pending_order(&self, lease: &A64) -> Option<PendingOrder> {
        (*lease == self.owner.order).then(|| PendingOrder {
            payer: [0x91; 64],
            terms: self.owner.terms(),
            chain_time_s: 1_000,
        })
    }
    async fn parent(&self, seller_wallet: &A64) -> Option<Parent> {
        (*seller_wallet == self.owner.seller).then(|| Parent {
            key: self.owner.parent.verifying_key().to_bytes(),
            identity_sha256: sbc3::Registration(self.owner.registration()).identity_sha256(),
        })
    }
    async fn delivery(&self, lease: &A64) -> Option<CommittedDelivery> {
        let committed = self.committed.lock().unwrap().clone();
        committed.filter(|_| *lease == self.owner.order)
    }
}

/// The daughter of `owner`.
struct Rental {
    owner: Arc<Owner>,
    chain: Arc<OwnChain>,
    lease: Arc<Lease>,
    router: Router,
}

/// A delivered daughter with its committed Delivery.
struct Served {
    r: Rental,
    delivery: Delivery,
}

impl Rental {
    fn new(seed: u8) -> Self {
        let owner = Arc::new(Owner::new(seed));
        let chain = Arc::new(OwnChain {
            owner: owner.clone(),
            committed: Mutex::default(),
        });
        let lease = Lease::new(
            owner.boot(),
            profile(),
            artifacts(),
            collateral(),
            Arc::new(EchoAttestor),
            chain.clone(),
            Arc::new(TestWorkload::default()),
        )
        .unwrap();
        Self {
            router: lease.clone().router(),
            owner,
            chain,
            lease,
        }
    }

    async fn ask(&self, connection: u64, route: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let path = format!("/v1/sandbox/{route}");
        post(&self.router, connection, &path, body).await
    }

    async fn answer(&self, connection: u64, route: &str, body: Vec<u8>) -> Vec<u8> {
        let (status, body) = self.ask(connection, route, body).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        body
    }

    fn session(&self, challenge: [u8; 32], purpose: &str) -> Vec<u8> {
        let o = &self.owner;
        let terms_sha256 = o.terms().sha256();
        session_for(challenge, &o.order, &o.seller, &terms_sha256, purpose)
    }

    /// The Boot opening and the Assignment of this daughter's own challenge on connection 1.
    async fn challenged(&self) -> (AttestationOpening<Boot>, Assignment) {
        let boot = self.answer(1, "attest", boot_request([0x22; 32])).await;
        let mut a = Assignment {
            allocation: self.owner.boot().placement.sha256(),
            boot_sha256: self.owner.boot().sha256(),
            lease: self.owner.order,
            terms_sha256: self.owner.terms().sha256(),
            seller_wallet: self.owner.seller,
            ..assignment([0; 32])
        };
        let body = self.answer(1, "assign", assignment_scope(&a)).await;
        let v: Value = serde_json::from_slice(&body).unwrap();
        a.challenge = unhex(v["challenge"].as_str().unwrap()).try_into().unwrap();
        (opening([0x22; 32], &boot), a)
    }

    /// Assigns, hands over and commits this daughter's delivery.
    async fn deliver(self) -> Served {
        let o = self.owner.clone();
        let (boot, assignment) = self.challenged().await;
        let body = submit(&assignment, &o.parent, &o.allocation);
        self.answer(1, "assign", body).await;
        let request = self.session([0x25; 32], "delivery");
        let session = opening::<Session>([0x25; 32], &self.answer(1, "attest", request).await);
        let h = assignment.sha256();
        let evidence = DeliveryEvidence {
            boot,
            boot_view: view([0x2b; 32]),
            assignment,
            parent_signature: o.parent.sign(&h).to_bytes(),
            assignment_signature: o.allocation.sign(&h).to_bytes(),
            session: session.clone(),
            session_view: view(DECISION_BLOCK),
            buyer_wallet_init: None,
            module: None,
        };
        let delivery = Delivery {
            manifest: session.record,
            attestation_challenge: [0x25; 32],
            evidence_sha256: evidence.sha256(),
        };
        let preimage = sbc3::Preimage {
            kind: sbc3::LEASE_DELIVERED,
            scope: sbc3::scope(&NETWORK, &o.order, &o.seller),
            issued_at: 1_000,
            digest: delivery.sha256(),
            aux: key(9).verifying_key().to_bytes(),
        };
        let signature = o.parent.sign(&sha256(&preimage.to_bytes())).to_bytes();
        let certificate = sbc3::Certificate {
            preimage,
            signature,
        }
        .to_bytes();
        let decision = Decision {
            block_id: DECISION_BLOCK,
            order_init_hash: [0x97; 32],
            terms_sha256: delivery.manifest.terms_sha256,
            checkpoint_time: 1_000,
            authority_until: 2_000,
            registration: o.registration(),
        };
        let handoff = handoff_body(&certificate, &decision, &delivery, &evidence);
        self.answer(1, "assign", handoff).await;
        let carrier = [&o.registration()[..], &[0; 8], &certificate].concat();
        *self.chain.committed.lock().unwrap() = Some(CommittedDelivery {
            delivery: delivery.clone(),
            carrier: carrier.try_into().unwrap(),
            ends_at: 1_000 + 3_600,
            chain_time_s: 1_000,
        });
        Served { r: self, delivery }
    }
}

impl Served {
    fn scope(&self) -> Scope {
        Scope::from_canonical(&scope_body(&self.delivery)).unwrap()
    }

    /// The Access that this daughter asks for on `connection`.
    async fn offered(&self, connection: u64, challenge: u8) -> Access {
        let request = self.r.session([challenge; 32], "live");
        self.r.answer(connection, "attest", request).await;
        let scope = scope_body(&self.delivery);
        let body = self.r.answer(connection, "session", scope).await;
        let v: Value = serde_json::from_slice(&body).unwrap();
        Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap()
    }

    /// The answer to that Access signed by `signer`.
    async fn signed(&self, connection: u64, access: &Access, signer: &SigningKey) -> (u16, String) {
        let body = access_submit(&self.scope(), access, signer);
        let (status, body) = self.r.ask(connection, "session", body).await;
        (status, String::from_utf8(body).unwrap())
    }

    /// The token this daughter gives its own owner on `connection`.
    async fn token(&self, connection: u64, challenge: u8) -> [u8; 32] {
        let access = self.offered(connection, challenge).await;
        self.token_for(connection, &access).await
    }

    async fn token_for(&self, connection: u64, access: &Access) -> [u8; 32] {
        let (status, body) = self.signed(connection, access, &self.r.owner.access).await;
        assert_eq!(status, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let token = unhex(v["access_token"].as_str().unwrap());
        token.try_into().unwrap()
    }

    /// The answer to a rekey authorization of this daughter's own candidate, signed by `parent`.
    async fn rekey(&self, connection: u64, parent: &SigningKey) -> (u16, Vec<u8>) {
        let boot = boot_request([0x71; 32]);
        let boot = self.r.answer(connection, "attest", boot).await;
        let boot = AttestationOpening::<Boot>::from_canonical(&boot).unwrap();
        let session = self.r.session([0x72; 32], "rekey");
        let session = self.r.answer(connection, "attest", session).await;
        let session = AttestationOpening::<Session>::from_canonical(&session).unwrap();
        let delivered = Delivered {
            delivery: self.delivery.clone(),
            carrier: Vec::new(),
            handoff: Vec::new(),
        };
        let previous = self.delivery.sha256();
        let authorized = RekeyAuthorization {
            lease: self.r.owner.order,
            ..authorization(&delivered, previous, 1, &boot, &session)
        };
        let body = rekey_body(&authorized, parent);
        self.r.ask(connection, "assign", body).await
    }
}

fn bad_signature(answer: &str) {
    assert_eq!(code(answer.as_bytes()), "bad_signature");
    assert!(!answer.contains("access_token"), "{answer}");
}

/// SEC-12 "cross-session authorization": each of two owners signs the outstanding Access challenge
/// of the other's daughter with his own key and gets no token there, while his own daughter serves
/// him.
#[tokio::test]
async fn an_owner_opens_only_his_own_daughter() {
    let (one, two) = tokio::join!(Rental::new(0x20).deliver(), Rental::new(0x30).deliver());
    for (own, other) in [(&one, &two), (&two, &one)] {
        let theirs = other.offered(6, 0x31).await;
        let (status, answer) = other.signed(6, &theirs, &own.r.owner.access).await;
        assert_eq!(status, 401);
        bad_signature(&answer);
        let token = own.token(5, 0x32).await;
        assert!(own.r.lease.admit(ConnectionId(5), &token).is_some());
        // The refused signature used up nothing of the owner whose challenge it was.
        let token = other.token_for(6, &theirs).await;
        assert!(other.r.lease.admit(ConnectionId(6), &token).is_some());
        assert!(own.r.lease.admit(ConnectionId(6), &token).is_none());
    }
}

/// SEC-12: a secret stolen from one owner, his token, his access key or his parent's key, opens
/// what it opens at his own daughter, and nothing at the other one that runs beside it, also not
/// with a fresh signature over that daughter's own challenge.
#[tokio::test]
async fn a_stolen_secret_opens_only_the_daughter_it_belongs_to() {
    let (one, two) = tokio::join!(Rental::new(0x20).deliver(), Rental::new(0x30).deliver());
    let own_token = two.token(5, 0x31).await;

    // The token.
    let token = one.token(5, 0x31).await;
    assert!(one.r.lease.admit(ConnectionId(5), &token).is_some());
    assert!(two.r.lease.admit(ConnectionId(5), &token).is_none());

    // The access key.
    let access_key = &one.r.owner.access;
    for (daughter, opened) in [(&one, 200), (&two, 401)] {
        let access = daughter.offered(6, 0x32).await;
        let (status, answer) = daughter.signed(6, &access, access_key).await;
        assert_eq!(status, opened);
        if opened == 401 {
            bad_signature(&answer);
        }
    }

    // The parent's key: the Assignment of a daughter that has none yet.
    let parent_key = &one.r.owner.parent;
    for (seed, opened) in [(0x20, 200), (0x30, 401)] {
        let fresh = Rental::new(seed);
        let (_, a) = fresh.challenged().await;
        let body = submit(&a, parent_key, &fresh.owner.allocation);
        let (status, answer) = fresh.ask(1, "assign", body).await;
        assert_eq!(status, opened);
        assert_eq!(fresh.lease.assigned_lease().is_some(), opened == 200);
        if opened == 401 {
            assert_eq!(code(&answer), "bad_signature");
        }
    }
    assert!(two.r.lease.admit(ConnectionId(5), &own_token).is_some());

    // The parent's key: the authorization of a new transport key.
    let endpoint = Origin::parse("https://198.51.100.9:8700").unwrap();
    for (daughter, opened) in [(&one, 200), (&two, 401)] {
        let switched = daughter.r.lease.begin_rekey([0x14; 32], endpoint, from(8));
        assert_eq!(switched, Ok(()));
        let (status, answer) = daughter.rekey(8, parent_key).await;
        assert_eq!(status, opened, "{}", String::from_utf8_lossy(&answer));
    }
    let (status, _) = two.rekey(8, &two.r.owner.parent).await;
    assert_eq!(status, 200);
}

/// Interfaces §4.3: the token is random: two daughters with the same inputs, connection and live
/// challenge give different ones, and ask for different Access.
#[tokio::test]
async fn equal_inputs_give_no_equal_token() {
    let (one, two) = tokio::join!(Rental::new(0x20).deliver(), Rental::new(0x20).deliver());
    let mut given = Vec::new();
    for daughter in [&one, &two] {
        let access = daughter.offered(5, 0x31).await;
        let token = daughter.token_for(5, &access).await;
        given.push((access.challenge, token));
    }
    assert_ne!(given[0].0, given[1].0);
    assert_ne!(given[0].1, given[1].1);
}
