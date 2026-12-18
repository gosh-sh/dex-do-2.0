//! GOSH Sandbox §§2, 4-5 and Interfaces §4.3: the order's lifecycle from its proven events and
//! the exact Delivery of the order's selected seller from the linked finalized `stream.invoice` transaction.

use crate::order::Prepared;
use crate::{Error, Result};
use sandbox_records::sbc3::{self, Carrier, Certificate, Registration};
use sandbox_records::{Delivery, NetworkRelease, Record, A64};
use tee_event_proof::{Event, Inbound};
use tee_seller::sandbox::{self as seller, Closed, Delivered, VerifiedOrder, ORDER_CREATED};

/// The verified delivery of the order's selected seller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDelivery {
    pub delivered: Delivered,
    pub delivery: Delivery,
    /// The exact canonical Delivery opening bytes.
    pub delivery_bytes: Vec<u8>,
    /// The raw stamped registration[113] || subject[8] || SBC3[187].
    pub carrier: [u8; sbc3::CARRIER_LEN],
    pub registration: Registration,
}

/// The order as its proven events show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    /// No proven successful funded init: not a valid order (§2).
    Absent,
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
            order: self.address,
            terms: self.init.terms.clone(),
            terms_sha256: self.terms_sha256,
            rent: self.rent,
            nonce: self.nonce,
            init_hash: self.init_hash,
        }
    }
}

/// Applies the order's proven events, in chain order, to its lifecycle. Every event must be the
/// order's own; a malformed or unlinked fact refuses the whole reading.
pub fn observe(
    release: &NetworkRelease,
    order: &Prepared,
    events: &[(Event, Inbound)],
) -> Result<Lifecycle> {
    observe_order(release, &order.verified(), events)
}

/// [`observe`] of the order whose verified created event carries exactly `order`; the daughter,
/// which holds no prepared order, takes it from the order's first proven event.
pub fn observe_order(
    release: &NetworkRelease,
    order: &VerifiedOrder,
    events: &[(Event, Inbound)],
) -> Result<Lifecycle> {
    advance(release, order, Lifecycle::Absent, events)
}

/// Applies the order's next proven events, in chain order, to the lifecycle `state` that its
/// earlier events gave.
pub fn advance(
    release: &NetworkRelease,
    order: &VerifiedOrder,
    mut state: Lifecycle,
    events: &[(Event, Inbound)],
) -> Result<Lifecycle> {
    for (event, inbound) in events {
        state = match (state, event.event_name.as_str()) {
            (Lifecycle::Absent, ORDER_CREATED) => {
                let verified = seller::verify(event, inbound, release)
                    .map_err(|_| Error::Unverified("order_created"))?;
                if verified != *order {
                    return Err(Error::Unverified("order_created of another order"));
                }
                Lifecycle::Pending
            }
            (Lifecycle::Pending, seller::LEASE_DELIVERED) => {
                let delivered = seller::lease_delivered(event, &order.order)
                    .ok_or(Error::Unverified("lease_delivered"))?;
                Lifecycle::Active(Box::new(verified_delivery_of(
                    release, order, &delivered, inbound,
                )?))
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
                if name != ORDER_CREATED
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
/// verified created facts from the order's first proven `tee.sandbox.order_created`, which must be
/// the funded created event of exactly `lease`, and the lifecycle of all its events; `None`
/// without it. The VM's own `avm.account.init` of the deploy precedes it (§2).
pub fn observe_lease(
    release: &NetworkRelease,
    lease: &A64,
    events: &[(Event, Inbound)],
) -> Result<Option<(VerifiedOrder, Lifecycle)>> {
    let Some((event, inbound)) = events.iter().find(|(e, _)| e.event_name == ORDER_CREATED) else {
        return Ok(None);
    };
    let order =
        seller::verify(event, inbound, release).map_err(|_| Error::Unverified("order_created"))?;
    if order.order != *lease {
        return Err(Error::Unverified("order_created of another order"));
    }
    let observed = observe_order(release, &order, events)?;
    Ok(Some((order, observed)))
}

fn split(a: &A64) -> ([u8; 32], [u8; 32]) {
    let mut d = [0; 32];
    let mut x = [0; 32];
    d.copy_from_slice(&a[..32]);
    x.copy_from_slice(&a[32..]);
    (d, x)
}

/// Interfaces §4.3: the exact Delivery and stamped carrier of the linked transaction.
pub fn verified_delivery(
    release: &NetworkRelease,
    order: &Prepared,
    delivered: &Delivered,
    inbound: &Inbound,
) -> Result<VerifiedDelivery> {
    verified_delivery_of(release, &order.verified(), delivered, inbound)
}

/// [`verified_delivery`] of the order whose verified created event carries exactly `order`.
pub fn verified_delivery_of(
    release: &NetworkRelease,
    order: &VerifiedOrder,
    delivered: &Delivered,
    inbound: &Inbound,
) -> Result<VerifiedDelivery> {
    let bad = |what| Error::Unverified(what);
    // The W4 `stream.invoice` from the selected seller's wallet to this order (§4, M C9).
    if inbound.deploy
        || inbound.method_id != tee_seller::method_id("stream.invoice")
        || inbound.destination != split(&order.order)
        || inbound.source != Some(split(&delivered.seller_wallet))
    {
        return Err(bad("delivery transaction"));
    }
    // G12 ABI bytes: u32le length, then the content.
    let content = inbound
        .body
        .get(4..)
        .filter(|c| u32::try_from(c.len()).is_ok_and(|n| inbound.body[..4] == n.to_le_bytes()))
        .ok_or(bad("delivery carrier"))?;
    let carrier = Carrier::parse(content).map_err(|_| bad("delivery carrier"))?;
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
        delivered: *delivered,
        delivery_bytes: opening.to_vec(),
        delivery,
        carrier: carrier.stamped(),
        registration: carrier.registration,
    })
}

pub use tee_seller::daughter_chain::{buyer_wallet_init, ACCOUNT_INIT};
