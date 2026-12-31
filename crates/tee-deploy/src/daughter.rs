//! The module's check of a daughter's pre-assignment Boot proof (canon change C5.5;
//! GOSH Sandbox §3, §4; Interfaces §4.2).
//!
//! "For an admitted daughter select the expected Boot stage from the provisioning
//! operation, run the shared platform, measurement and collateral checks with the
//! fresh Boot challenge, and verify daughter-domain REPORT_DATA over the exact Boot
//! record and the SPKI of the actual connection. ... Compare the attested SPKI, exact
//! allocation, requested release and certified IP before signing TDA2." The shared
//! platform checks supply the authenticated REPORT_DATA and release id; this module
//! checks everything the Boot record binds.

use crate::orders::DeployOrder;
use sandbox_records::{
    canon::{Origin, Reader},
    sbc3, AttestationOpening, Boot, BootKey, DaughterOrder, Placement, Record,
};
use std::net::SocketAddr;
use tee_miner_verifier::Collateral;

/// What the module provisioned.
pub struct Expected {
    pub network: [u8; 32],
    /// The exact allocation (GOSH Sandbox §4 Placement).
    pub placement: Placement,
    /// The requested daughter release.
    pub release_id: [u8; 32],
    /// The certified IP and port of the machine.
    pub address: SocketAddr,
    /// SHA-256 of the console machine ID (GOSH Sandbox §4 Boot `machine_id_sha256`).
    pub machine_id_sha256: [u8; 32],
}

/// Checks the exact `{record:Boot,evidence,collateral}` response to the module's
/// `challenge`. `verify` runs the shared platform, measurement and collateral checks of the
/// evidence, requiring the given daughter REPORT_DATA, and returns the authenticated release
/// id; `connection_spki_sha256` is the SPKI digest of the actual connection's leaf.
pub fn check_boot(
    body: &[u8],
    challenge: &[u8; 32],
    verify: impl FnOnce(&[u8], &Collateral, &[u8; 64]) -> Result<[u8; 32], String>,
    connection_spki_sha256: &[u8; 32],
    expected: &Expected,
) -> Result<AttestationOpening<Boot>, String> {
    let bad = |_| "invalid daughter Boot response".to_owned();
    let mut reader = Reader::new(body).map_err(bad)?;
    let mut o = reader.obj().map_err(bad)?;
    // Extensions X12.2: the complete AttestationOpening echoes the requester's challenge.
    let echoed: [u8; 32] = o.key("challenge").and_then(|r| r.hex()).map_err(bad)?;
    if echoed != *challenge {
        return Err("invalid daughter Boot response".to_owned());
    }
    let collateral = o
        .key("collateral")
        .and_then(|r| r.array(|r| r.hex_var()))
        .map_err(bad)?;
    let evidence = o.key("evidence").and_then(|r| r.hex_var()).map_err(bad)?;
    let record = o.key("record").and_then(Boot::decode).map_err(bad)?;
    o.end().map_err(bad)?;
    reader.finish().map_err(bad)?;
    let [opening] = collateral.as_slice() else {
        return Err("the daughter Boot must carry exactly one collateral opening".into());
    };
    let typed =
        tee_seller::daughter::read_collateral(opening).ok_or("invalid daughter Boot collateral")?;
    let report_data = sbc3::report_data(sbc3::STAGE_BOOT, challenge, &record.sha256());
    let verified_release_id = verify(&evidence, &typed, &report_data)?;
    let bound = record.tls_spki_sha256 == *connection_spki_sha256
        && record.network == expected.network
        && record.placement == expected.placement
        && record.daughter_release == expected.release_id
        && verified_release_id == expected.release_id
        && record.endpoint == Origin(expected.address.ip(), expected.address.port())
        && record.key == BootKey::MachineIdSha256(expected.machine_id_sha256);
    if !bound {
        return Err("the daughter Boot does not bind the provisioned machine".to_owned());
    }
    Ok(AttestationOpening {
        record,
        challenge: *challenge,
        evidence,
        collateral,
    })
}

/// The GOSH Sandbox §2 funded-order predicate of the open order an R2 daughter order links,
/// as the chain read proved it at the current finalized decision checkpoint.
// Pending is the ordinary case and every Facts holds one inline; boxing it saves nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuyerOrder {
    /// "If any proof is absent, stale, inconsistent, invalid or unknown, ignore until a
    /// verified current state is available": the order stays pending.
    Unknown,
    /// The committed Delivery started the paid term, which ends at chain time `ends_at`.
    Active { ends_at: u64 },
    /// CLOSED, delivered or not: final.
    Closed,
    /// Funded PENDING, with the identity of its committed operational init and the
    /// `Terms.seller_wallet` it selects.
    Pending {
        order: [u8; 64],
        customer_pubkey: [u8; 32],
        nonce: [u8; 32],
        init_hash: [u8; 32],
        seller_wallet: [u8; 64],
        /// `Terms.seconds`, the paid term.
        seconds: u64,
        paid_at: u64,
        /// The rent its contract pays at the delivery.
        rent: u128,
    },
}

impl BuyerOrder {
    pub(super) fn expired_before_delivery(&self, now: u64) -> bool {
        matches!(self, Self::Pending { paid_at, seconds, .. }
            if now.saturating_sub(*paid_at) > *seconds)
    }

    /// Market D5: the funded order is proved CLOSED, or chain time `now` has reached its paid end.
    pub fn ended(&self, now: u64) -> bool {
        match self {
            BuyerOrder::Closed => true,
            BuyerOrder::Active { ends_at } => *ends_at <= now,
            BuyerOrder::Unknown | BuyerOrder::Pending { .. } => false,
        }
    }
}

/// What the chain read proved about one daughter order of the module operator's order
/// contract (`TEE_Market.md` R2, R7, K3; technical section 22.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The exact signed R2 DaughterOrder.
    pub order: DaughterOrder,
    /// The block time of its `deploy.daughter.ordered`.
    pub ordered_at: u64,
    /// The seller wallet R2 derived from the order's `seller_pubkey` and stored with it
    /// (GOSH Sandbox §4 DaughterOrder).
    pub seller_wallet: [u8; 64],
    /// The K3 serving (module release, generation) at the checkpoint.
    pub serving: Option<([u8; 32], u64)>,
    /// The daughter release has effectively retired under K3 at the checkpoint.
    pub retired: bool,
    /// K3 admitted the packaged manifest and R7 installed the order's exact association
    /// `{release_id,hosting_profile_sha256,provider_name,service_binding_sha256,
    /// module_release_id,module_generation}` (GOSH Sandbox Extensions X3, X14; R7).
    pub admitted: bool,
    pub buyer: BuyerOrder,
    /// The delivery answer hash R7 recorded (`deploy.daughter.recorded`).
    pub recorded: Option<[u8; 32]>,
    /// The original signed TDA2 delivery recovered from the Nitro input that produced the
    /// code contract's certification (C5.8).
    pub delivery: Option<Vec<u8>>,
    /// The frozen delivery answer hash of the R7 deletion request (`deploy.delete.order`);
    /// zero for an undelivered order.
    pub delete: Option<[u8; 32]>,
    /// The TDA2 answers that the Nitro verifier accepted for an order whose R7 deletion request
    /// names no delivery.
    pub undelivered: Vec<Vec<u8>>,
    /// R7 completed the deletion (`deploy.delete.completed`).
    pub deleted: bool,
    /// A refused notification that V12 still requires and permits the current module to
    /// relay, as the chain read proved it.
    pub relay: Option<Relay>,
}

/// Market D5: "Relay a refused certification, recording or disposal notification through V12
/// while it is still required and permitted"; V12 relay: "`relay` is `certify` for a proved
/// original Nitro mode 0 success whose K3 call refused, `record` for the same success with a
/// proved K3 certification pending its R7 acknowledgement, or `dispose` for a proved original
/// Nitro TDD1 outcome 0 or 2 whose R7 call refused".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
    pub wallet_id: [u8; 32],
    pub generation: u64,
    pub mode: RelayMode,
    /// The original signed TDA2 (certify, record) or TDD1 (dispose) of the proved original
    /// accepted Nitro transaction.
    pub answer: Vec<u8>,
    pub answer_sig: [u8; 64],
}

/// In the order of the effects that they acknowledge: of two required relays the later goes first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelayMode {
    Certify,
    Record,
    Dispose,
}

impl RelayMode {
    pub const ALL: [Self; 3] = [Self::Certify, Self::Record, Self::Dispose];

    /// The V12 `relay` field value.
    pub fn name(self) -> &'static str {
        match self {
            RelayMode::Certify => "certify",
            RelayMode::Record => "record",
            RelayMode::Dispose => "dispose",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Start,
    /// Unknown or not yet provable: no console work and no answer yet.
    Pending,
    /// Definitively not eligible: no new provider create.
    Refused,
}

/// The daughter console scope (technical section 22.6): the active session proved the
/// tenant frozen in R2.
pub fn in_scope(facts: &Facts, session_tenant: Option<[u8; 32]>) -> bool {
    session_tenant == Some(facts.order.tenant_sha256)
}

/// Market D5: "Check effective retirement from the code contract before starting attempts or
/// sending fresh delivery under V12"; "Start or finish fresh daughter delivery only in the
/// serving generation fixed by R2"; technical section 22.6: "only the serving generation can
/// start a new daughter delivery".
pub fn delivery(facts: &Facts, module_release_id: &[u8; 32]) -> Gate {
    let o = &facts.order;
    if facts.delete.is_some()
        || facts.deleted
        || facts.retired
        || !facts.admitted
        || o.module_release_id != *module_release_id
    {
        return Gate::Refused;
    }
    match facts.serving {
        None => Gate::Pending,
        Some(serving) if serving == (o.module_release_id, o.module_generation) => Gate::Start,
        Some(_) => Gate::Refused,
    }
}

/// Match every part of the proved R2 order's deployment identity before console work.
pub(crate) fn matches_order(facts: &Facts, event: &DeployOrder) -> bool {
    let o = &facts.order;
    o.order_contract == event.order_contract
        && o.order == event.order
        && o.ordering_wallet == event.wallet
        && o.provider_name == event.provider
        && o.release_id == event.release_id
}

/// Market D5 and technical section 22, "Deployment order": whether a new provisioning
/// attempt for this daughter order may start.
pub fn gate(
    facts: &Facts,
    event: &DeployOrder,
    module_release_id: &[u8; 32],
    session_tenant: Option<[u8; 32]>,
) -> Gate {
    let o = &facts.order;
    if !matches_order(facts, event) || facts.recorded.is_some() || facts.delete.is_some() {
        return Gate::Refused;
    }
    match delivery(facts, module_release_id) {
        Gate::Start => {}
        other => return other,
    }
    if !in_scope(facts, session_tenant) {
        return Gate::Pending;
    }
    match &facts.buyer {
        BuyerOrder::Unknown => Gate::Pending,
        // GOSH Sandbox §3: no new provider create for a delivered or closed order.
        BuyerOrder::Active { .. } | BuyerOrder::Closed => Gate::Refused,
        BuyerOrder::Pending {
            order,
            customer_pubkey,
            nonce,
            init_hash,
            seller_wallet,
            seconds: _,
            paid_at: _,
            rent: _,
        } => {
            // GOSH Sandbox Canon Changes: "The module independently verifies the funded
            // buyer order and equality of the seller before provider mutation."
            if *order == o.lease
                && *customer_pubkey == o.lease_owner
                && *nonce == o.lease_nonce
                && *init_hash == o.lease_init_hash
                && *seller_wallet == facts.seller_wallet
            {
                Gate::Start
            } else {
                Gate::Refused
            }
        }
    }
}
