//! Interfaces §§4.2-4.4: the original evidence bundle, the transport replacement lineage, the
//! fresh live Session attestation on the actual connection and the Access exchange.

use crate::connection::{call, Exchange};
use crate::lifecycle::VerifiedDelivery;
use crate::{Error, Result};
use sandbox_records::canon::{self, obj, Reader};
use sandbox_records::crypto::verify_strict;
use sandbox_records::sbc3::{self, STAGE_BOOT, STAGE_SESSION};
use sandbox_records::{
    Access, AttestationOpening, Boot, BootKey, DeliveryEvidence, ModuleEvidence, NetworkRelease,
    Placement, Record, RekeyOpening, Scope, Session,
};
/// The supervisor's session route (Interfaces §4.3).
const SESSION: &str = "/v1/sandbox/session";

/// The daughter appraisal of the shared verifier core (GOSH Sandbox §4, Interfaces §4.2).
pub use tee_seller::daughter::{
    appraised, module_boot, Appraiser, Daughter, DaughterAppraiser, Trust,
};
pub use tee_seller::daughter_chain::{Lineage, ModuleChain};

/// The authenticated module delivery of the selected seller's daughter and the proved events it was read
/// from (GOSH Sandbox §3, Interfaces §4.3); absent on the direct route.
pub struct Module<'a> {
    pub release: &'a NetworkRelease,
    pub lineage: Lineage,
    pub chain: ModuleChain<'a>,
}

/// Interfaces §4.3: the original DeliveryEvidence opens exactly the committed hashes of the
/// delivered Delivery, under the stamped parent and the original allocation key: the direct Boot
/// key, or on the module route the dedicated ordering-wallet key of the authenticated delivery,
/// whose K3 certification, R7 recording and V12 answer the evidence names. `appraiser` is the one
/// of the time of the delivery (Security Protocol S5).
pub fn check_evidence(
    selected: &VerifiedDelivery,
    evidence: &DeliveryEvidence,
    appraiser: &dyn Appraiser,
    module: Option<&Module<'_>>,
) -> Result<()> {
    let bad = |what| Error::Unverified(what);
    let d = &selected.delivery;
    let m = &d.manifest;
    if evidence.sha256() != d.evidence_sha256 {
        return Err(bad("evidence hash"));
    }
    // Extensions X12: both original historical appraisals name a selected verifier policy.
    if evidence.boot_view.policies.is_empty() || evidence.session_view.policies.is_empty() {
        return Err(bad("appraisal view"));
    }
    let boot = &evidence.boot.record;
    let assignment = &evidence.assignment;
    let assignment_sha256 = assignment.sha256();
    let allocation_key = match (&boot.placement, boot.key, module) {
        (Placement::Vlek { .. }, BootKey::AssignmentPubkey(key), None)
            if evidence.module.is_none() =>
        {
            key
        }
        (Placement::Module { .. }, BootKey::MachineIdSha256(_), Some(md)) => {
            let l = &md.lineage;
            let named = ModuleEvidence {
                certification: l.certification,
                recording: l.recording,
                machine: l.machine,
            };
            if evidence.module != Some(named) {
                return Err(bad("module evidence"));
            }
            l.ordering_signer
        }
        _ => return Err(bad("placement")),
    };
    if evidence.session.record != *m
        || evidence.session.challenge != d.attestation_challenge
        || boot.sha256() != m.boot_sha256
        || assignment_sha256 != m.assignment_sha256
        || boot.network != m.network
        || boot.daughter_release != m.daughter_release
        || boot.profile != m.profile
        || assignment.network != m.network
        || assignment.lease != m.lease
        || assignment.terms_sha256 != m.terms_sha256
        || assignment.seller_wallet != m.seller_wallet
        || assignment.boot_sha256 != m.boot_sha256
        || assignment.allocation != boot.placement.sha256()
    {
        return Err(bad("evidence opening"));
    }
    if !verify_strict(
        &selected.registration.miner_pubkey(),
        &assignment_sha256,
        &evidence.parent_signature,
    ) || !verify_strict(
        &allocation_key,
        &assignment_sha256,
        &evidence.assignment_signature,
    ) {
        return Err(bad("assignment signatures"));
    }
    let original = appraised(
        appraiser,
        &evidence.boot,
        STAGE_BOOT,
        &boot.daughter_release,
        &boot.placement,
    )
    .zip(appraised(
        appraiser,
        &evidence.session,
        STAGE_SESSION,
        &m.daughter_release,
        &boot.placement,
    ));
    let Some((boot_daughter, session_daughter)) = original else {
        return Err(bad("original attestation"));
    };
    if let Some(md) = module {
        let hw = &md.lineage.hw_identity;
        if !module_boot(boot, &md.lineage, &boot_daughter, hw)
            || session_daughter.hw_identity != *hw
        {
            return Err(bad("module delivery"));
        }
    }
    Ok(())
}

/// Interfaces §4.4, Extensions X12: follows the ordered replacement lineage from the original
/// binding and returns the currently authorized Session. Each replacement opens its complete
/// RekeyEvidence: the candidate openings and the authorization the original stamped parent
/// signed for exactly them. On the module route the authorization names the successful recheck of
/// the original delivery (V12 mode 1) whose signed TDA2 commits its Boot, on that recheck's
/// hardware. `appraisers` has the one of the time of each replacement (Security Protocol S5).
pub fn current_binding(
    selected: &VerifiedDelivery,
    evidence: &DeliveryEvidence,
    rekeys: &[RekeyOpening],
    appraisers: &[&dyn Appraiser],
    module: Option<&Module<'_>>,
) -> Result<Session> {
    let bad = |what| Error::Unverified(what);
    let original = &selected.delivery.manifest;
    let delivery_sha256 = selected.delivery.sha256();
    let mut previous = delivery_sha256;
    let mut current = original.clone();
    if appraisers.len() != rekeys.len() {
        return Err(bad("rekey"));
    }
    for (i, (opening, &appraiser)) in rekeys.iter().zip(appraisers).enumerate() {
        let r = &opening.record;
        let e = &opening.evidence;
        let a = &e.authorization;
        let session = &e.session.record;
        let boot: &Boot = &e.boot.record;
        let expected = Session {
            boot_sha256: session.boot_sha256,
            tls_spki_sha256: session.tls_spki_sha256,
            endpoint: session.endpoint,
            ..original.clone()
        };
        let placement = &evidence.boot.record.placement;
        let rechecked = match (module, &a.recheck) {
            (None, None) => None,
            (Some(md), Some(at)) => Some(
                tee_seller::daughter_chain::recheck(
                    md.release,
                    placement,
                    &md.lineage,
                    at,
                    &boot.sha256(),
                    &md.chain,
                )
                .ok_or(bad("recheck"))?,
            ),
            _ => return Err(bad("recheck")),
        };
        let boot_daughter = appraised(
            appraiser,
            &e.boot,
            STAGE_BOOT,
            &boot.daughter_release,
            &boot.placement,
        );
        let session_daughter = appraised(
            appraiser,
            &e.session,
            STAGE_SESSION,
            &session.daughter_release,
            &boot.placement,
        );
        let (Some(boot_daughter), Some(session_daughter)) = (boot_daughter, session_daughter)
        else {
            return Err(bad("rekey"));
        };
        if let Some(hw) = rechecked {
            if boot_daughter.hw_identity != hw || session_daughter.hw_identity != hw {
                return Err(bad("rekey"));
            }
        }
        if r.network != original.network
            || r.lease != original.lease
            || r.delivery_sha256 != delivery_sha256
            || r.previous_binding_sha256 != previous
            || Some(r.generation) != u64::try_from(i + 1).ok()
            || r.boot_sha256 != boot.sha256()
            || r.session_sha256 != session.sha256()
            || session.boot_sha256 != r.boot_sha256
            || *session != expected
            || boot.placement != evidence.boot.record.placement
            || boot.network != original.network
            || boot.daughter_release != original.daughter_release
            || boot.profile != original.profile
            || r.evidence_sha256 != e.sha256()
            || a.network != r.network
            || a.lease != r.lease
            || a.delivery_sha256 != r.delivery_sha256
            || a.previous_binding_sha256 != r.previous_binding_sha256
            || a.generation != r.generation
            || a.boot_sha256 != r.boot_sha256
            || a.session_sha256 != r.session_sha256
            || a.candidate_spki_sha256 != session.tls_spki_sha256
            || a.boot_challenge != e.boot.challenge
            || a.session_challenge != e.session.challenge
            || !verify_strict(
                &selected.registration.miner_pubkey(),
                &a.sha256(),
                &e.parent_signature,
            )
            || !verify_strict(&original.accounting_pubkey, &r.sha256(), &opening.signature)
        {
            return Err(bad("rekey"));
        }
        previous = r.sha256();
        current = session.clone();
    }
    Ok(current)
}

/// The `/v1/sandbox/attest` stage-1 request of purpose `live` for the order's delivered lease: the fresh
/// customer appraisal of the actual committed binding (Interfaces §4.2).
pub fn attest_request(selected: &VerifiedDelivery, challenge: &[u8; 32]) -> Vec<u8> {
    let m = &selected.delivery.manifest;
    let mut o = Vec::new();
    let mut w = obj(&mut o);
    canon::hex(w.key("challenge"), challenge);
    canon::hex(w.key("lease"), &m.lease);
    canon::string(w.key("purpose"), "live");
    canon::hex(w.key("seller_wallet"), &m.seller_wallet);
    canon::string(w.key("stage"), "session");
    canon::hex(w.key("terms_sha256"), &m.terms_sha256);
    w.end();
    o
}

/// The `/v1/sandbox/attest` response `{record,evidence,collateral}` as the opening of `challenge`.
pub fn attest_response(bytes: &[u8], challenge: &[u8; 32]) -> Result<AttestationOpening<Session>> {
    tee_seller::daughter::attest_response(bytes, challenge)
        .ok_or(Error::Unverified("attest response"))
}

/// Interfaces §4.2-4.3: the fresh live Session on this connection is the current binding, its
/// report carries this client's challenge under the original `placement`, and the actual TLS key
/// is the attested one; on the module route its hardware is the ordering wallet's current W6
/// machine (GOSH Sandbox §3).
pub fn check_live(
    live: &AttestationOpening<Session>,
    current: &Session,
    placement: &Placement,
    spki_sha256: &[u8; 32],
    appraiser: &dyn Appraiser,
    module: Option<&Module<'_>>,
) -> Result<()> {
    let daughter = appraised(
        appraiser,
        live,
        STAGE_SESSION,
        &current.daughter_release,
        placement,
    );
    let hardware = match (daughter, module) {
        (Some(d), Some(md)) => d.hw_identity == md.lineage.current_hw_identity,
        (Some(_), None) => true,
        (None, _) => false,
    };
    if live.record != *current || current.tls_spki_sha256 != *spki_sha256 || !hardware {
        return Err(Error::Unverified("live attestation"));
    }
    Ok(())
}

/// The first `/v1/sandbox/session` response of Extensions X12.1:
/// `{access,certificate,current_binding_sha256,current_generation,delivery,evidence_sha256,
/// live_sha256}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub access: Access,
    pub certificate: [u8; sbc3::CARRIER_LEN],
    pub current_binding_sha256: [u8; 32],
    pub current_generation: u64,
    pub delivery: Vec<u8>,
    pub evidence_sha256: [u8; 32],
    pub live_sha256: [u8; 32],
}

pub fn offer(bytes: &[u8]) -> Result<Offer> {
    let parse = || -> sandbox_records::Result<Offer> {
        let mut r = Reader::new(bytes)?;
        let mut o = r.obj()?;
        let v = Offer {
            access: Access::decode(o.key("access")?)?,
            certificate: o.key("certificate")?.hex()?,
            current_binding_sha256: o.key("current_binding_sha256")?.hex()?,
            current_generation: o.key("current_generation")?.u64()?,
            delivery: sandbox_records::Delivery::decode(o.key("delivery")?)?.to_canonical(),
            evidence_sha256: o.key("evidence_sha256")?.hex()?,
            live_sha256: o.key("live_sha256")?.hex()?,
        };
        o.end()?;
        r.finish()?;
        Ok(v)
    };
    parse().map_err(|_| Error::Unverified("session response"))
}

/// The Extensions X12.1 read `{generation,opening,scope}` of `opening` (`delivery`, `live` or
/// `rekey`).
pub fn read_request(scope: &Scope, opening: &str, generation: u64) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = obj(&mut o);
    canon::dec(w.key("generation"), generation);
    canon::string(w.key("opening"), opening);
    scope.encode(w.key("scope"));
    w.end();
    o
}

/// The immutable evidence objects the session response commits (Extensions X12.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Openings {
    pub evidence: DeliveryEvidence,
    pub live: AttestationOpening<Session>,
    pub rekeys: Vec<RekeyOpening>,
}

/// Extensions X12.1: reads on the same connection the original DeliveryEvidence and every
/// RekeyOpening of generation 1..current, each checked against the digest that commits it or the
/// delivered daughter's signature; the live opening this connection already retained from `/attest`
/// is reused when its H is `live_sha256`, otherwise it is read.
pub async fn read_openings(
    exchange: &mut dyn Exchange,
    selected: &VerifiedDelivery,
    scope: &Scope,
    offer: &Offer,
    live: &AttestationOpening<Session>,
) -> Result<Openings> {
    let bad = |what| Error::Unverified(what);
    let evidence = DeliveryEvidence::from_canonical(&read(exchange, scope, "delivery", 0).await?)
        .map_err(|_| bad("evidence read"))?;
    if evidence.sha256() != offer.evidence_sha256 {
        return Err(bad("evidence hash"));
    }
    let live = if live.sha256() == offer.live_sha256 {
        live.clone()
    } else {
        AttestationOpening::<Session>::from_canonical(
            &read(exchange, scope, "live", offer.current_generation).await?,
        )
        .map_err(|_| bad("evidence read"))?
    };
    let mut rekeys = Vec::new();
    for generation in 1..=offer.current_generation {
        let opening =
            RekeyOpening::from_canonical(&read(exchange, scope, "rekey", generation).await?)
                .map_err(|_| bad("evidence read"))?;
        // The answer itself names how many there are: only what the daughter signed is kept.
        let key = &selected.delivery.manifest.accounting_pubkey;
        if opening.record.generation != generation
            || !verify_strict(key, &opening.record.sha256(), &opening.signature)
        {
            return Err(bad("rekey"));
        }
        rekeys.push(opening);
    }
    Ok(Openings {
        evidence,
        live,
        rekeys,
    })
}

/// One Extensions X12.1 read: the exact body of its success.
async fn read(
    exchange: &mut dyn Exchange,
    scope: &Scope,
    opening: &str,
    generation: u64,
) -> Result<Vec<u8>> {
    let json = [("content-type", "application/json".to_owned())];
    let request = read_request(scope, opening, generation);
    match call(exchange, http::Method::POST, SESSION, &json, request).await? {
        (200, body) => Ok(body),
        (status @ (429 | 500..), _) => Err(Error::Status(status)),
        _ => Err(Error::Unverified("evidence read")),
    }
}

/// Interfaces §4.3, Extensions X12.1: the whole session response and its read openings against
/// the verified delivery, the fresh live opening of this connection and its actual key: the
/// original evidence, the replacement lineage up to the current binding and generation the
/// response names, and the live opening of that binding; returns the Access to sign. `appraiser`
/// judges the live opening now, `originals` the delivery and each replacement at its own time.
#[allow(clippy::too_many_arguments)]
pub fn check_offer(
    selected: &VerifiedDelivery,
    scope: &Scope,
    offer: &Offer,
    openings: &Openings,
    live: &AttestationOpening<Session>,
    spki_sha256: &[u8; 32],
    appraiser: &dyn Appraiser,
    originals: &[&dyn Appraiser],
    module: Option<&Module<'_>>,
) -> Result<Access> {
    if offer.delivery != selected.delivery_bytes
        || offer.certificate != selected.carrier
        || offer.evidence_sha256 != selected.delivery.evidence_sha256
    {
        return Err(Error::Unverified("session delivery"));
    }
    let evidence = &openings.evidence;
    let (&delivery, replacements) = originals
        .split_first()
        .ok_or(Error::Unverified("original attestation"))?;
    check_evidence(selected, evidence, delivery, module)?;
    let current = current_binding(selected, evidence, &openings.rekeys, replacements, module)?;
    let binding = openings
        .rekeys
        .last()
        .map_or_else(|| selected.delivery.sha256(), |r| r.record.sha256());
    if binding != offer.current_binding_sha256
        || openings.rekeys.len() as u64 != offer.current_generation
    {
        return Err(Error::Unverified("current binding"));
    }
    if openings.live != *live || live.sha256() != offer.live_sha256 {
        return Err(Error::Unverified("session live opening"));
    }
    check_live(
        live,
        &current,
        &evidence.boot.record.placement,
        spki_sha256,
        appraiser,
        module,
    )?;
    let a = &offer.access;
    if a.network != selected.delivery.manifest.network
        || a.lease != scope.lease
        || a.request_sha256 != scope.sha256()
        || a.tls_spki_sha256 != *spki_sha256
    {
        return Err(Error::Unverified("access"));
    }
    Ok(offer.access)
}

/// The second `/v1/sandbox/session` request: `{scope,access,signature}`.
pub fn submit_request(scope: &Scope, access: &Access, signature: &[u8; 64]) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = obj(&mut o);
    access.encode(w.key("access"));
    scope.encode(w.key("scope"));
    canon::hex(w.key("signature"), signature);
    w.end();
    o
}

/// The success response: exactly `{access_token:X32}`, plus `recovery_capsule:X80` exactly when
/// the delivered Session has `inference = true` (Interfaces §4.3).
pub fn token(bytes: &[u8], inference: bool) -> Result<([u8; 32], Option<[u8; sbc3::CAPSULE_LEN]>)> {
    let parse = || -> sandbox_records::Result<([u8; 32], Option<[u8; sbc3::CAPSULE_LEN]>)> {
        let mut r = Reader::new(bytes)?;
        let mut o = r.obj()?;
        let t = o.key("access_token")?.hex()?;
        let capsule = if inference {
            Some(o.key("recovery_capsule")?.hex()?)
        } else {
            None
        };
        o.end()?;
        r.finish()?;
        Ok((t, capsule))
    };
    parse().map_err(|_| Error::Unverified("access token"))
}
