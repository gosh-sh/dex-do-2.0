//! GOSH Sandbox §§2, 4-5 and Interfaces §4.3: the order's lifecycle from its events and
//! the exact Delivery of the order's selected seller from the parts of its `lease_delivered`.

use crate::order::Prepared;
use crate::{Error, Result};
use sandbox_records::sbc3::{self, Carrier, Certificate, Registration};
use sandbox_records::{Delivery, NetworkRelease, Record, Session, A64};
use tee_seller::address;
use tee_seller::avm_events::Event;
use tee_seller::sandbox::{self as seller, Closed, Delivered, VerifiedOrder, ORDER_CREATED};

/// The verified delivery of the order's selected seller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDelivery {
    pub payer: A64,
    pub delivered: Delivered,
    pub delivery: Delivery,
    /// The exact canonical Delivery opening bytes.
    pub delivery_bytes: Vec<u8>,
    /// The raw stamped registration[113] || subject[8] || SBC3[187].
    pub carrier: [u8; sbc3::CARRIER_LEN],
    pub registration: Registration,
}

/// The order as its events show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    /// No successful funded init: not a valid order (§2).
    Absent,
    AwaitingFunding,
    Pending,
    Active(Box<VerifiedDelivery>),
    Closed {
        closed: Closed,
        selected: Option<Box<VerifiedDelivery>>,
    },
}

impl Prepared {
    /// The facts a verified created event of this exact order carries.
    pub fn verified(&self) -> VerifiedOrder {
        VerifiedOrder {
            payer: self.payer,
            funding_wallet: self.init.funding_wallet.clone(),
            order: self.address,
            terms: self.init.order.terms.clone(),
            terms_sha256: self.terms_sha256,
            rent: self.rent,
            nonce: self.nonce,
            init_hash: self.init_hash,
        }
    }
}

/// Applies the order's events, in chain order, to its lifecycle. Every event must be the
/// order's own; a malformed or incomplete fact refuses the whole reading.
pub fn observe(release: &NetworkRelease, order: &Prepared, events: &[Event]) -> Result<Lifecycle> {
    observe_order(release, &order.verified(), events)
}

/// [`observe`] of the order whose verified created event carries exactly `order`; the daughter,
/// which holds no prepared order, takes it from the order's first event.
pub fn observe_order(
    release: &NetworkRelease,
    order: &VerifiedOrder,
    events: &[Event],
) -> Result<Lifecycle> {
    advance(release, order, Lifecycle::Absent, events)
}

/// Applies the order's next events, in chain order, to the lifecycle `state` that its
/// earlier events gave.
pub fn advance(
    release: &NetworkRelease,
    order: &VerifiedOrder,
    mut state: Lifecycle,
    events: &[Event],
) -> Result<Lifecycle> {
    for event in events {
        state = match (state, event.event_name.as_str()) {
            (Lifecycle::Absent, ORDER_CREATED) => {
                let verified = seller::verify_init(events, release, &order.funding_wallet)
                    .map_err(|_| Error::Unverified("order_created"))?;
                if verified != *order {
                    return Err(Error::Unverified("order_created of another order"));
                }
                Lifecycle::AwaitingFunding
            }
            (Lifecycle::AwaitingFunding, seller::ORDER_FUNDED)
                if seller::principal_funded(order, event) =>
            {
                Lifecycle::Pending
            }
            (Lifecycle::Pending, seller::LEASE_DELIVERED) => {
                let delivered = seller::lease_delivered(event, &order.order)
                    .ok_or(Error::Unverified("lease_delivered"))?;
                let delivery = verified_delivery_of(release, order, &delivered, event)?;
                Lifecycle::Active(Box::new(delivery))
            }
            (s @ (Lifecycle::Pending | Lifecycle::Active(_)), seller::LEASE_CLOSED) => {
                let closed = seller::lease_closed(event, &order.order)
                    .ok_or(Error::Unverified("lease_closed"))?;
                let selected = match s {
                    Lifecycle::Active(w) => Some(w),
                    _ => None,
                };
                if closed.delivered != selected.is_some() {
                    return Err(Error::Unverified("lease_closed disagrees with delivery"));
                }
                Lifecycle::Closed { closed, selected }
            }
            // Other order events (release_requested, native refusals) change no lifecycle here.
            (s, name)
                if name != seller::ORDER_FUNDED
                    && name != ORDER_CREATED
                    && name != seller::LEASE_DELIVERED
                    && name != seller::LEASE_CLOSED =>
            {
                s
            }
            _ => return Err(Error::Unverified("event out of order")),
        };
    }
    Ok(state)
}

/// The daughter's reading of the order at `lease` (GOSH Sandbox §3, Interfaces §4.2): the
/// verified created facts from the order's `tee.sandbox.order_created`, which must be
/// the funded created event of exactly `lease`, and the lifecycle of all its events; `None`
/// without it. The VM's own `avm.account.init` of the deploy precedes it (§2).
pub fn observe_lease(
    release: &NetworkRelease,
    lease: &A64,
    events: &[Event],
) -> Result<Option<(VerifiedOrder, Lifecycle)>> {
    if !events.iter().any(|e| e.event_name == ORDER_CREATED) {
        return Ok(None);
    }
    let order = seller::verify(events, release).map_err(|_| Error::Unverified("order_created"))?;
    if order.order != *lease {
        return Err(Error::Unverified("order_created of another order"));
    }
    let observed = observe_order(release, &order, events)?;
    Ok(Some((order, observed)))
}

/// Interfaces §4.3: the exact Delivery and stamped carrier of the `lease_delivered` `event`.
pub fn verified_delivery(
    release: &NetworkRelease,
    order: &Prepared,
    delivered: &Delivered,
    event: &Event,
) -> Result<VerifiedDelivery> {
    verified_delivery_of(release, &order.verified(), delivered, event)
}

/// [`verified_delivery`] of the order whose verified created event carries exactly `order`.
pub fn verified_delivery_of(
    release: &NetworkRelease,
    order: &VerifiedOrder,
    delivered: &Delivered,
    event: &Event,
) -> Result<VerifiedDelivery> {
    let bad = |what| Error::Unverified(what);
    // §4: what the order took from the selected seller's wallet.
    let part = event.part("tee.sandbox.delivery_carrier");
    let stamped = part.and_then(|part| hex::decode(part.field("carrier", "data")?).ok());
    let stamped = stamped.filter(|carrier| carrier.len() == sbc3::CARRIER_LEN);
    let opening = event.joined("tee.sandbox.delivery");
    let opening = opening.ok_or(bad("delivery opening"))?;
    let length = u32::try_from(opening.len()).map_err(|_| bad("delivery opening"))?;
    let mut content = stamped.ok_or(bad("delivery carrier"))?;
    content.extend_from_slice(&length.to_le_bytes());
    content.extend_from_slice(&opening);
    let carrier = Carrier::parse(&content).map_err(|_| bad("delivery carrier"))?;
    let opening = carrier.delivery.ok_or(bad("delivery trailer"))?;
    let certificate = Certificate::parse(&carrier.certificate).map_err(|_| bad("sbc3"))?;
    let p = &certificate.preimage;
    let (network, vector) = (&release.network, &release.market_package_vector);
    let aux_wallet = sbc3::wallet(network, vector, &p.aux).map_err(|_| bad("sbc3 aux"))?;
    if p.kind != sbc3::LEASE_DELIVERED
        || !certificate.verify(&carrier.registration.miner_pubkey())
        || p.scope != sbc3::scope(network, &order.order, &delivered.seller_wallet)
        || aux_wallet != delivered.seller_wallet
        || p.digest != delivered.digest
        || sandbox_records::crypto::sha256(opening) != delivered.digest
    {
        return Err(bad("sbc3"));
    }
    let delivery = Delivery::from_canonical(opening).map_err(|_| bad("delivery opening"))?;
    let m = &delivery.manifest;
    let terms = &order.terms;
    if m.network != release.network
        || m.lease != order.order
        || m.terms_sha256 != order.terms_sha256
        || m.seller_wallet != delivered.seller_wallet
        || delivered.seller_wallet != terms.seller_wallet
        || m.parent_identity_sha256 != carrier.registration.identity_sha256()
        || m.profile != terms.profile
        || !m.observed_resources.covers(&terms.profile)
        || m.inference.as_ref().map(|i| i.inference_policy_sha256)
            != terms.inference_policy_sha256()
        || delivered.rent != order.rent
    {
        return Err(bad("delivery opening"));
    }
    Ok(VerifiedDelivery {
        payer: order.payer,
        delivered: *delivered,
        delivery_bytes: opening.to_vec(),
        delivery,
        carrier: carrier.stamped(),
        registration: carrier.registration,
    })
}

/// Extensions X12: a binding that replaced the delivery, with the chain time of its event.
pub type Replacement = ([u8; 32], u64);

/// Extensions X12: the replacements of the `selected` delivery that the order's events give, in
/// chain order, and the address box of the current binding: that of the last replacement, from the
/// Session of its `tee.sandbox.rekey`, or the delivered one.
pub fn current(
    selected: &VerifiedDelivery,
    events: &[Event],
) -> Result<(Vec<Replacement>, [u8; address::LEN])> {
    let m = &selected.delivery.manifest;
    let mut bindings = Vec::new();
    let mut endpoint = m.endpoint;
    for event in events.iter().filter(|e| e.event_name == seller::REKEY) {
        let bad = Error::Unverified("rekey event");
        let Some(rekeyed) = seller::rekey(event, &m.lease) else {
            return Err(bad);
        };
        let session = event.joined("tee.sandbox.session");
        let session = session.and_then(|session| Session::from_canonical(&session).ok());
        let Some(session) = session.filter(|s| s.sha256() == rekeyed.session_sha256) else {
            return Err(bad);
        };
        bindings.push((rekeyed.binding_sha256, event.time));
        endpoint = session.endpoint;
    }
    Ok((bindings, endpoint))
}

pub use tee_seller::daughter_chain::{buyer_wallet_init, ACCOUNT_INIT};
