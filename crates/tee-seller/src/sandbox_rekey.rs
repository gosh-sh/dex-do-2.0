//! Extensions X12, Interfaces §4.4: the original measured parent's side of a transport
//! replacement of a live delivered daughter. The daughter generates its new TLS key itself and
//! serves it on new connections; the parent notices it as a leaf key other than the current
//! Session's on its own connection to the authenticated allocation's endpoint, independently
//! appraises the fresh Boot and rekey-purpose Session on that exact connection, has its measured
//! core sign the RekeyAuthorization (Security Protocol S4 REKEY_AUTHORIZE), hands it to the
//! daughter on the same connection, verifies the Rekey the original accounting key signed and
//! submits `sandbox.rekey` to the order. The new binding is current only after the order's own
//! verified `tee.sandbox.rekey`. A consumed authorization is kept and resent unchanged, never
//! replaced (X12.2 "Preserve original openings on unknown outcome"); a sent `sandbox.rekey` is
//! sent again only after its proven refusal or the proof that it never ran (P19).
//!
//! After a restart, or once the order commits a generation this run did not send, the parent
//! recovers the original Delivery, its stamped carrier and evidence and the committed lineage
//! from the daughter's bounded evidence reads (X12.1) on a connection whose live Session it
//! appraised, each checked against the order's verified H(Delivery) and `tee.sandbox.rekey`
//! digests. An appraised daughter of the order that contradicts them has lost the original
//! continuity: no successor exchange follows (Security Protocol S5 "otherwise terminal stop").
//!
//! When the daughter is reached at another endpoint of its authenticated placement but still
//! serves the current key, the parent retires that key deliberately (Interfaces §4.4): it takes
//! a one-use challenge on `/assign`, has its measured core sign the RekeyStart (Security
//! Protocol S4 REKEY_START) and hands it to the daughter on the same connection; the daughter's
//! new key then enters the exchange above.

use super::{challenge, scope_request, Connection, Found, Hosting, Lifecycle, Market, Placed};
use super::{one_hex, Rental, STAGE_SESSION};
use crate::daughter::{self, Appraiser, BootScope};
use crate::sandbox::{self, Outcome};
use sandbox_records::canon::{self, Reader};
use sandbox_records::{
    crypto, sbc3, Access, AttestationOpening, Boot, Decision, Delivery, DeliveryEvidence, Record,
    Rekey, RekeyAuthorization, RekeyEvidence, RekeyOpening, RekeyStart, SandboxRekey, Scope,
    Session,
};

/// The certified original delivery and the current transport binding of its daughter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Committed {
    delivery: Delivery,
    /// The original W4 carrier registration[113] || subject[8] || SBC3[187] of the invoice.
    carrier: [u8; sbc3::CARRIER_LEN],
    /// The current generation, binding, Boot and Session.
    pub(super) generation: u64,
    pub(super) binding: [u8; 32],
    boot: Boot,
    pub(super) session: Session,
    /// The authorization the daughter may have consumed, until its Rekey is verified.
    authorized: Option<Box<Authorized>>,
    /// The `sandbox.rekey` of the next generation, its Boot and its outcome.
    sent: Option<Box<(SandboxRekey, Boot, Outcome)>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Authorized {
    authorization: RekeyAuthorization,
    parent_signature: [u8; 64],
    boot: AttestationOpening<Boot>,
    session: AttestationOpening<Session>,
}

impl Committed {
    /// The delivery of the W4 invoice sent with `certificate` for `decision`.
    pub(super) fn new(
        delivery: &Delivery,
        evidence: &DeliveryEvidence,
        decision: &Decision,
        certificate: &[u8; sbc3::CERT_LEN],
    ) -> Self {
        let mut carrier = [0; sbc3::CARRIER_LEN];
        carrier[..sbc3::REGISTRATION_LEN].copy_from_slice(&decision.registration);
        carrier[sbc3::REGISTRATION_LEN + 8..].copy_from_slice(certificate);
        Self {
            delivery: delivery.clone(),
            carrier,
            generation: 0,
            binding: delivery.sha256(),
            boot: evidence.boot.record.clone(),
            session: delivery.manifest.clone(),
            authorized: None,
            sent: None,
        }
    }

    /// The order's verified `tee.sandbox.rekey` of the sent successor makes it current; an
    /// earlier generation is history. `false` for any other binding, one this run did not send.
    pub(super) fn committed(&mut self, generation: u64, binding: &[u8; 32]) -> bool {
        if generation < self.generation {
            return true;
        }
        if generation == self.generation {
            return *binding == self.binding;
        }
        let ours = self.sent.as_ref().is_some_and(|sent| {
            sent.0.record.generation == generation && sent.0.record.sha256() == *binding
        });
        if !ours {
            return false;
        }
        let Some((call, boot, _)) = self.sent.take().map(|sent| *sent) else {
            return false;
        };
        self.generation = generation;
        self.binding = *binding;
        self.boot = boot;
        self.session = call.session;
        self.authorized = None;
        true
    }

    /// The outcome of the sent `sandbox.rekey` that the order did not commit yet.
    pub(super) fn awaited(&self) -> Option<Outcome> {
        self.sent.as_ref().map(|sent| sent.2)
    }

    /// M G11: the order refused the sent `sandbox.rekey`.
    pub(super) fn refused(&mut self) {
        if let Some(sent) = self.sent.as_mut() {
            if matches!(sent.2, Outcome::Accepted | Outcome::Unknown) {
                sent.2 = Outcome::Refused;
            }
        }
    }
}

impl Lifecycle {
    /// One step of a transport replacement of the rental's daughter, `placed` on the direct
    /// route; the authenticated placement when the endpoint changed.
    pub(super) async fn rekey(
        &self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
    ) -> Option<Placed> {
        let order = rental.order.order;
        let committed = {
            let state = self.state();
            let work = state.work.get(&order)?;
            let ours = |c: &&Committed| {
                work.delivered
                    .is_some_and(|d| d.digest == c.delivery.sha256())
            };
            work.committed.as_deref().filter(ours)?.clone()
        };
        if let Some(sent) = &committed.sent {
            if sent.2 == Outcome::Refused
                || sent.2 == Outcome::Unknown
                    && self.never_ran(market, &order, "sandbox.rekey", None).await
            {
                let outcome = self
                    .send(market, &order, sandbox::rekey_call(&order, &sent.0))
                    .await;
                self.update(&order, |c| {
                    if let Some(sent) = c.sent.as_mut() {
                        sent.2 = outcome;
                    }
                });
            }
            return None;
        }
        let (mut connection, current) = self.reach(hosting, rental, placed).await?;
        let moved = (current != *placed).then(|| current.clone());
        let authorized = match committed.authorized.clone() {
            Some(authorized) => *authorized,
            None if connection.spki_sha256() != committed.session.tls_spki_sha256 => {
                let authorized = self
                    .authorize(
                        market,
                        appraiser,
                        rental,
                        &current,
                        connection.as_mut(),
                        &committed,
                    )
                    .await;
                let Some(authorized) = authorized else {
                    return moved;
                };
                // From here the daughter may consume it: it is never replaced.
                self.update(&order, |c| {
                    c.authorized = Some(Box::new(authorized.clone()))
                });
                authorized
            }
            None => {
                if moved.is_some() {
                    self.start(market, rental, connection.as_mut(), &committed)
                        .await;
                }
                return moved;
            }
        };
        let Some(call) = handoff(connection.as_mut(), &authorized, &committed).await else {
            return moved;
        };
        let outcome = self
            .send(market, &order, sandbox::rekey_call(&order, &call))
            .await;
        let boot = authorized.boot.record;
        self.update(&order, |c| c.sent = Some(Box::new((call, boot, outcome))));
        moved
    }

    /// Recovers the committed binding of the rental's daughter, `placed` on the direct route;
    /// the authenticated placement when the endpoint changed.
    pub(super) async fn recover(
        &self,
        hosting: &dyn Hosting,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
    ) -> Option<Placed> {
        let order = rental.order.order;
        let (delivered, chain) = {
            let state = self.state();
            let work = state.work.get(&order)?;
            (work.delivered, work.rekeys.clone())
        };
        let digest = delivered
            .filter(|d| d.seller_wallet == self.inputs.seller_wallet)?
            .digest;
        let (mut connection, current) = self.reach(hosting, rental, placed).await?;
        let moved = (current != *placed).then(|| current.clone());
        let found = self
            .lineage(
                appraiser,
                rental,
                &current,
                connection.as_mut(),
                &digest,
                &chain,
            )
            .await;
        let mut state = self.state();
        let work = state.work.get_mut(&order)?;
        match found {
            // A generation committed meanwhile is recovered next.
            Some(Ok(_)) if work.rekeys != chain => {}
            Some(Ok(committed)) => work.committed = Some(Box::new(committed)),
            Some(Err(what)) => {
                work.lost = true;
                println!(
                    "{}",
                    serde_json::json!({"defect":{"to":hex::encode(order),"continuity":what}})
                );
            }
            None => {}
        }
        moved
    }

    /// The committed lineage the appraised daughter on `connection` serves: `None` without a
    /// verified answer, an error when it contradicts the order's verified digests `digest`
    /// (H(Delivery)) and `chain` (binding and Session of each committed generation).
    async fn lineage(
        &self,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
        connection: &mut dyn Connection,
        digest: &[u8; 32],
        chain: &[([u8; 32], [u8; 32])],
    ) -> Option<Result<Committed, &'static str>> {
        let order = &rental.order;
        let (network, seller_wallet) = (self.inputs.release.network, self.inputs.seller_wallet);
        // Interfaces §4.2 live: a fresh appraisal of the committed binding on this connection.
        let live_challenge = challenge();
        let live = connection
            .post(
                "/v1/sandbox/attest",
                scope_request(order, &seller_wallet, Some((&live_challenge, "live"))),
            )
            .await
            .and_then(|r| daughter::attest_response::<Session>(&r, &live_challenge))?;
        let release = self.inputs.manifest.release_id;
        daughter::appraised(appraiser, &live, STAGE_SESSION, &release, &placed.placement)?;
        let l = &live.record;
        if l.network != network
            || l.lease != order.order
            || l.seller_wallet != seller_wallet
            || l.terms_sha256 != order.terms_sha256
            || l.tls_spki_sha256 != connection.spki_sha256()
        {
            return None;
        }
        // Extensions X12.1: the first session response and the immutable evidence reads.
        let scope = Scope {
            lease: order.order,
            delivery_sha256: *digest,
        };
        let offer = connection
            .post("/v1/sandbox/session", scope.to_canonical())
            .await?;
        let offer = Offer::parse(&offer)?;
        if offer.delivery.sha256() != *digest {
            return Some(Err("delivery"));
        }
        let delivery = offer.delivery;
        let carrier = offer.certificate;
        let certificate = sbc3::Certificate::parse(&carrier[sbc3::REGISTRATION_LEN + 8..]).ok()?;
        let p = &certificate.preimage;
        if p.kind != sbc3::LEASE_DELIVERED
            || p.digest != *digest
            || p.scope != sbc3::scope(&network, &order.order, &seller_wallet)
            || carrier[sbc3::REGISTRATION_LEN..sbc3::REGISTRATION_LEN + 8] != [0; 8]
            || offer.evidence_sha256 != delivery.evidence_sha256
            || offer.live_sha256 != live.sha256()
            || offer.current_generation != chain.len() as u64
        {
            return None;
        }
        let evidence = connection
            .post("/v1/sandbox/session", read_request(&scope, "delivery", 0))
            .await
            .and_then(|b| DeliveryEvidence::from_canonical(&b).ok())
            .filter(|e| e.sha256() == delivery.evidence_sha256)?;
        let mut binding = *digest;
        let mut boot = evidence.boot.record.clone();
        let mut session = delivery.manifest.clone();
        for (generation, (committed, session_sha256)) in (1..).zip(chain) {
            let opening = connection
                .post(
                    "/v1/sandbox/session",
                    read_request(&scope, "rekey", generation),
                )
                .await
                .and_then(|b| RekeyOpening::from_canonical(&b).ok())?;
            let r = &opening.record;
            let e = &opening.evidence;
            if r.evidence_sha256 != e.sha256() {
                return None;
            }
            if r.sha256() != *committed
                || r.generation != generation
                || r.previous_binding_sha256 != binding
                || r.delivery_sha256 != *digest
                || r.session_sha256 != *session_sha256
                || e.session.record.sha256() != *session_sha256
                || e.boot.record.sha256() != r.boot_sha256
                || !crypto::verify_strict(
                    &delivery.manifest.accounting_pubkey,
                    &r.sha256(),
                    &opening.signature,
                )
            {
                return Some(Err("rekey"));
            }
            binding = *committed;
            boot = opening.evidence.boot.record;
            session = opening.evidence.session.record;
        }
        if offer.current_binding_sha256 != binding || *l != session {
            return Some(Err("binding"));
        }
        Some(Ok(Committed {
            delivery,
            carrier,
            generation: chain.len() as u64,
            binding,
            boot,
            session,
            authorized: None,
            sent: None,
        }))
    }

    /// A connection to the rental's daughter at `placed`, else at the endpoint the authenticated
    /// allocation lookup names for the same placement, and that placement.
    async fn reach(
        &self,
        hosting: &dyn Hosting,
        rental: &Rental,
        placed: &Placed,
    ) -> Option<(Box<dyn Connection>, Placed)> {
        if let Some(connection) = self.connect(hosting, rental, &placed.endpoint).await {
            return Some((connection, placed.clone()));
        }
        match hosting.find(rental).await {
            Ok(Found::Placed(found))
                if found.placement == placed.placement && found.endpoint != placed.endpoint =>
            {
                Some((
                    self.connect(hosting, rental, &found.endpoint).await?,
                    *found,
                ))
            }
            _ => None,
        }
    }

    fn update(&self, order: &sandbox::A64, change: impl FnOnce(&mut Committed)) {
        if let Some(committed) = self
            .state()
            .work
            .get_mut(order)
            .and_then(|w| w.committed.as_mut())
        {
            change(committed);
        }
    }

    /// Interfaces §4.4: the RekeyStart of the current binding with the daughter's one-use
    /// challenge on `connection`, signed by the measured core and handed over on the same
    /// connection; `Some` once the daughter answered `{}`.
    async fn start(
        &self,
        market: &dyn Market,
        rental: &Rental,
        connection: &mut dyn Connection,
        committed: &Committed,
    ) -> Option<()> {
        let order = rental.order.order;
        let scope = Scope {
            lease: order,
            delivery_sha256: committed.delivery.sha256(),
        };
        let mut body = Vec::new();
        let mut w = canon::obj(&mut body);
        canon::hex(w.key("previous_binding_sha256"), &committed.binding);
        scope.encode(w.key("scope"));
        w.end();
        let reply = connection.post("/v1/sandbox/assign", body).await?;
        let start = RekeyStart {
            network: self.inputs.release.network,
            lease: order,
            previous_binding_sha256: committed.binding,
            challenge: one_hex(&reply, "challenge")?,
        };
        let request =
            sandbox::sign_start_request(&order, &start, &committed.carrier, &committed.delivery);
        let parent_signature = market
            .sign(request)
            .await
            .and_then(|r| sandbox::signed_assignment(&r))?;
        let mut body = Vec::new();
        let mut w = canon::obj(&mut body);
        canon::hex(w.key("parent_signature"), &parent_signature);
        start.encode(w.key("rekey_start"));
        w.end();
        let reply = connection.post("/v1/sandbox/assign", body).await?;
        (reply == b"{}").then_some(())
    }

    /// The fresh Boot and rekey-purpose Session of the candidate key on this exact connection,
    /// appraised independently; only the key, the endpoint, the Boot nonce, the Boot digest and
    /// the address box of the Session, which only the customer opens, differ from the current
    /// binding. The measured core signs H(RekeyAuthorization) of the next generation.
    async fn authorize(
        &self,
        market: &dyn Market,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
        connection: &mut dyn Connection,
        committed: &Committed,
    ) -> Option<Authorized> {
        let order = &rental.order;
        let (network, seller_wallet) = (self.inputs.release.network, self.inputs.seller_wallet);
        let release = self.inputs.manifest.release_id;
        let spki = connection.spki_sha256();
        let boot_challenge = challenge();
        let response = connection
            .post(
                "/v1/sandbox/attest",
                daughter::boot_request(&boot_challenge),
            )
            .await?;
        let scope = BootScope {
            network,
            placement: placed.placement.clone(),
            release,
            profile: order.terms.profile,
            endpoint: placed.endpoint,
            spki_sha256: spki,
        };
        let presented = daughter::attest_response::<Boot>(&response, &boot_challenge)?;
        let expected_boot = Boot {
            tls_spki_sha256: spki,
            endpoint: placed.endpoint,
            nonce: presented.record.nonce,
            ..committed.boot.clone()
        };
        // Extensions X12: on the module route the module operator's proved recheck of the
        // original order for exactly this Boot, on whose hardware both appraisals run.
        let (boot, recheck) = match &placed.lineage {
            None => (
                daughter::check_boot(&response, &boot_challenge, &scope, appraiser, None)?,
                None,
            ),
            Some(lineage) => {
                let (at, hw) = market
                    .module_recheck(&placed.placement, lineage, &expected_boot.sha256())
                    .await?;
                let d = daughter::appraised(
                    appraiser,
                    &presented,
                    sbc3::STAGE_BOOT,
                    &release,
                    &placed.placement,
                )?;
                (d.hw_identity == hw).then_some((presented, Some((at, hw))))?
            }
        };
        let session_challenge = challenge();
        let session = connection
            .post(
                "/v1/sandbox/attest",
                scope_request(order, &seller_wallet, Some((&session_challenge, "rekey"))),
            )
            .await
            .and_then(|r| daughter::attest_response::<Session>(&r, &session_challenge))?;
        let expected_session = Session {
            boot_sha256: expected_boot.sha256(),
            tls_spki_sha256: spki,
            endpoint: session.record.endpoint,
            ..committed.session.clone()
        };
        let session_daughter = daughter::appraised(
            appraiser,
            &session,
            STAGE_SESSION,
            &release,
            &placed.placement,
        )?;
        if recheck.is_some_and(|(_, hw)| session_daughter.hw_identity != hw) {
            return None;
        }
        if boot.record != expected_boot || session.record != expected_session {
            return None;
        }
        // Both appraisals are recorded at the order's newest verified block.
        let block = self.state().work.get(&order.order)?.checkpoint?.0;
        let view = appraiser.view(&block)?;
        let authorization = RekeyAuthorization {
            network,
            lease: order.order,
            delivery_sha256: committed.delivery.sha256(),
            previous_binding_sha256: committed.binding,
            generation: committed.generation + 1,
            candidate_spki_sha256: spki,
            boot_challenge,
            session_challenge,
            boot_sha256: expected_boot.sha256(),
            session_sha256: expected_session.sha256(),
            boot_view: view.clone(),
            session_view: view,
            recheck: recheck.map(|(at, _)| at),
        };
        let request = sandbox::sign_rekey_request(
            &order.order,
            &authorization,
            &boot,
            &committed.carrier,
            &committed.delivery,
            &session,
        );
        let parent_signature = market
            .sign(request)
            .await
            .and_then(|r| sandbox::signed_assignment(&r))?;
        Some(Authorized {
            authorization,
            parent_signature,
            boot,
            session,
        })
    }
}

/// Extensions X12.1: the first `/v1/sandbox/session` response
/// `{access,certificate,current_binding_sha256,current_generation,delivery,evidence_sha256,
/// live_sha256}`; the parent requests no access.
struct Offer {
    certificate: [u8; sbc3::CARRIER_LEN],
    current_binding_sha256: [u8; 32],
    current_generation: u64,
    delivery: Delivery,
    evidence_sha256: [u8; 32],
    live_sha256: [u8; 32],
}

impl Offer {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes).ok()?;
        let mut o = r.obj().ok()?;
        Access::decode(o.key("access").ok()?).ok()?;
        let offer = Offer {
            certificate: o.key("certificate").ok()?.hex().ok()?,
            current_binding_sha256: o.key("current_binding_sha256").ok()?.hex().ok()?,
            current_generation: o.key("current_generation").ok()?.u64().ok()?,
            delivery: Delivery::decode(o.key("delivery").ok()?).ok()?,
            evidence_sha256: o.key("evidence_sha256").ok()?.hex().ok()?,
            live_sha256: o.key("live_sha256").ok()?.hex().ok()?,
        };
        o.end().ok()?;
        r.finish().ok()?;
        Some(offer)
    }
}

/// Extensions X12.1: the read `{generation,opening,scope}` of `opening`.
fn read_request(scope: &Scope, opening: &str, generation: u64) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    canon::dec(w.key("generation"), generation);
    canon::string(w.key("opening"), opening);
    scope.encode(w.key("scope"));
    w.end();
    o
}

/// Extensions X12.2: the rekey variant of `/v1/sandbox/assign` and its `{record,signature}`: the
/// Rekey of exactly this authorization and its evidence, signed by the original accounting key.
async fn handoff(
    connection: &mut dyn Connection,
    authorized: &Authorized,
    committed: &Committed,
) -> Option<SandboxRekey> {
    let a = &authorized.authorization;
    let mut body = Vec::new();
    let mut w = canon::obj(&mut body);
    canon::hex(w.key("parent_signature"), &authorized.parent_signature);
    a.encode(w.key("rekey_authorization"));
    w.end();
    let reply = connection.post("/v1/sandbox/assign", body).await?;
    let mut r = Reader::new(&reply).ok()?;
    let mut o = r.obj().ok()?;
    let record = Rekey::decode(o.key("record").ok()?).ok()?;
    let signature: [u8; 64] = o.key("signature").ok()?.hex().ok()?;
    o.end().ok()?;
    r.finish().ok()?;
    let evidence = RekeyEvidence {
        boot: authorized.boot.clone(),
        session: authorized.session.clone(),
        authorization: a.clone(),
        parent_signature: authorized.parent_signature,
    };
    let expected = Rekey {
        network: a.network,
        lease: a.lease,
        delivery_sha256: a.delivery_sha256,
        previous_binding_sha256: a.previous_binding_sha256,
        generation: a.generation,
        boot_sha256: a.boot_sha256,
        session_sha256: a.session_sha256,
        evidence_sha256: evidence.sha256(),
    };
    let accounting = &committed.delivery.manifest.accounting_pubkey;
    (record == expected && crypto::verify_strict(accounting, &record.sha256(), &signature)).then(
        || SandboxRekey {
            delivery: committed.delivery.clone(),
            record,
            signature,
            session: authorized.session.record.clone(),
        },
    )
}
