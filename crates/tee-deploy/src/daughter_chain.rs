//! The daughter facts of the module operator's order contract on the network (`TEE_Market.md`
//! K3, R2, R7; GOSH Sandbox §§2-4, Interfaces §3, Extensions X3, X14), read only from proved events
//! and the inbound messages of their transactions, never from a caller: the K3 admission of each
//! packaged daughter manifest with its NetworkRelease opening, the R7 associations and serving
//! pair, each signed R2 DaughterOrder, its R7 recording and disposal, and the funded state of the
//! buyer order it links.

use crate::daughter::{BuyerOrder, Facts};
use crate::PackagedManifest;
use sandbox_records::crypto::sha256;
use sandbox_records::{NetworkRelease, Record, Route};
use serde_json::Value;
use std::collections::BTreeMap;
pub use tee_seller::daughter_chain::linked_daughter_leases as leases;
use tee_seller::daughter_chain::{
    abi_json, bytes, daughter_order_identity, number, paid_daughter_order, values,
};
use tee_seller::sandbox::{self, Event, Inbound};

/// K3 (GOSH Sandbox Canon Changes §3.1, Security Protocol names).
pub const RELEASE_ADMITTED: &str = "tee.daughter_release.admitted";
pub const RELEASE_RETIRING: &str = "tee.daughter_release.retiring";
/// R7 and R2 (GOSH Sandbox Canon Changes §3.1).
pub const ORDER_ADMITTED: &str = "tee.daughter_order.admitted";
pub const ORDER_RETIRING: &str = "tee.daughter_order.retiring";
pub const ORDERED: &str = "deploy.daughter.ordered";
const RECORDED: &str = "deploy.daughter.recorded";
const DELETE_ORDER: &str = "deploy.delete.order";
const DELETE_COMPLETED: &str = "deploy.delete.completed";

/// The proved events of one account in chain order, each with its transaction's inbound message.
pub type Events = [(Event, Inbound)];

/// What the module read for its daughters.
pub struct Read<'a> {
    /// The contract with the deployer and miner code (K3).
    pub code_store: &'a [u8; 64],
    /// The module operator's order contract (R2, R7).
    pub order_contract: &'a [u8; 64],
    /// The module's 352-byte K1 package vector.
    pub vector: &'a [u8],
    pub k3: &'a Events,
    pub orders: &'a Events,
    /// The events of each buyer order an R2 DaughterOrder links.
    pub leases: &'a BTreeMap<[u8; 64], Vec<(Event, Inbound)>>,
}

/// One K3-admitted packaged daughter release: the NetworkRelease opened from the proved
/// `add_daughter` input and the latest scheduled retirement.
struct Admitted<'a> {
    packaged: &'a PackagedManifest,
    release: NetworkRelease,
    retire_at: Option<u64>,
}

/// A nested canonical typed record of a JSON ABI body, from its exact canonical bytes.
fn nested<R: Record>(body: &Value, key: &str) -> Option<R> {
    R::from_canonical(&serde_json::to_vec(body.get(key)?).ok()?).ok()
}

/// K3 `add_daughter` (Extensions X14): the packaged manifest is admitted with its digest and its
/// NetworkRelease opening hashes to the manifest's `network_release_sha256`, carries the module's
/// own package vector and the manifest's ServiceBinding.
fn admitted<'a>(read: &Read<'_>, packaged: &'a PackagedManifest) -> Option<Admitted<'a>> {
    let id = hex::encode(packaged.manifest.release_id);
    let mut found: Option<Admitted<'a>> = None;
    for (event, inbound) in read.k3 {
        let base = [
            ("manifest_sha256", "data"),
            ("platform", "data"),
            ("release_id", "data"),
        ];
        let vlek = [
            ("manifest_sha256", "data"),
            ("platform", "data"),
            ("release_id", "data"),
            ("vlek_miner_release", "data"),
        ];
        if let Some(v) = values(event, read.code_store, RELEASE_ADMITTED, &base)
            .or_else(|| values(event, read.code_store, RELEASE_ADMITTED, &vlek))
        {
            if v[2] != id {
                continue;
            }
            // K3 admits a release id once.
            if found.is_some() || bytes(v[0]) != Some(packaged.manifest_sha256) {
                return None;
            }
            let body = abi_json(&inbound.body)?;
            let release: NetworkRelease = nested(&body, "network_release")?;
            let m = &packaged.manifest;
            if release.sha256() != m.network_release_sha256
                || release.market_package_vector[..] != *read.vector
                || release.service_binding() != m.service_binding
            {
                return None;
            }
            found = Some(Admitted {
                packaged,
                release,
                retire_at: None,
            });
        } else if let Some(v) = values(
            event,
            read.code_store,
            RELEASE_RETIRING,
            &[("release_id", "data"), ("retire_at", "u64")],
        ) {
            if v[0] == id {
                found.as_mut()?.retire_at = Some(number(v[1])?);
            }
        }
    }
    found
}

/// GOSH Sandbox §2: the funded-order predicate of the buyer order `lease` from its proved events.
fn buyer(read: &Read<'_>, release: &NetworkRelease, lease: &[u8; 64]) -> BuyerOrder {
    let Some(events) = read.leases.get(lease) else {
        return BuyerOrder::Unknown;
    };
    let mut pending = None;
    for (event, inbound) in events {
        if sandbox::lease_delivered(event, lease).is_some()
            || sandbox::lease_closed(event, lease).is_some()
        {
            return BuyerOrder::Ineligible;
        }
        if let Ok(v) = sandbox::verify(event, inbound, release) {
            if v.order == *lease {
                pending = Some(BuyerOrder::Pending {
                    order: v.order,
                    customer_pubkey: v.terms.customer_pubkey,
                    nonce: v.nonce,
                    init_hash: v.init_hash,
                    seller_wallet: v.terms.seller_wallet,
                });
            }
        }
    }
    pending.unwrap_or(BuyerOrder::Unknown)
}

/// The facts of every R2 daughter order of a K3-admitted packaged release at chain time `now`.
/// An order whose packaged release K3 has not admitted with the packaged manifest is not read:
/// it stays unknown. `admitted` holds only for the exact R7 association of the order's release,
/// hosting profile, provider name, ServiceBinding and serving pair (X3, R7).
pub fn facts(read: &Read<'_>, packaged: &[PackagedManifest], now: u64) -> Vec<Facts> {
    let admitted: Vec<Admitted<'_>> = packaged.iter().filter_map(|p| admitted(read, p)).collect();
    let mut associations = Vec::new();
    let mut serving: Option<([u8; 32], u64)> = None;
    let mut retiring: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut recorded: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    let mut delete: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    let mut deleted: Vec<u64> = Vec::new();
    let mut ordered = Vec::new();
    let c = read.order_contract;
    for (event, inbound) in read.orders {
        if let Some(v) = values(
            event,
            c,
            ORDER_ADMITTED,
            &[
                ("hosting_profile_sha256", "data"),
                ("module_generation", "u64"),
                ("module_release_id", "data"),
                ("provider_name", "data"),
                ("release_id", "data"),
                ("service_binding_sha256", "data"),
            ],
        ) {
            let parsed = (|| {
                let pair = (bytes::<32>(v[2])?, number(v[1])?);
                let name = String::from_utf8(hex::decode(v[3]).ok()?).ok()?;
                Some((
                    bytes::<32>(v[4])?,
                    bytes::<32>(v[0])?,
                    name,
                    bytes::<32>(v[5])?,
                    pair,
                ))
            })();
            if let Some(a) = parsed {
                // R7: the newest notified generation is the serving pair.
                if serving.is_none_or(|(_, g)| g < a.4 .1) {
                    serving = Some(a.4);
                }
                associations.push(a);
            }
        } else if let Some(v) = values(
            event,
            c,
            ORDER_RETIRING,
            &[("release_id", "data"), ("retire_at", "u64")],
        ) {
            if let (Some(id), Some(at)) = (bytes(v[0]), number(v[1])) {
                retiring.insert(id, at);
            }
        } else if let Some(v) = values(
            event,
            c,
            RECORDED,
            &[("delivery_answer_sha256", "data"), ("order", "u64")],
        ) {
            if let (Some(answer), Some(order)) = (bytes(v[0]), number(v[1])) {
                recorded.insert(order, answer);
            }
        } else if let Some(v) = values(
            event,
            c,
            DELETE_ORDER,
            &[("delivery_answer_sha256", "data"), ("order", "u64")],
        ) {
            if let (Some(answer), Some(order)) = (bytes(v[0]), number(v[1])) {
                delete.insert(order, answer);
            }
        } else if let Some(v) = values(
            event,
            c,
            DELETE_COMPLETED,
            &[
                ("answer_sha256", "data"),
                ("order", "u64"),
                ("outcome", "u64"),
            ],
        ) {
            deleted.extend(number(v[1]));
        } else if event.event_name == ORDERED {
            ordered.push((event, inbound));
        }
    }
    let mut out = Vec::new();
    for (event, inbound) in ordered {
        let Some((_, release_id)) = daughter_order_identity(event, c) else {
            continue;
        };
        let Some(k3) = admitted
            .iter()
            .find(|a| a.packaged.manifest.release_id == release_id)
        else {
            continue;
        };
        let Some((order, seller_wallet)) =
            paid_daughter_order(c, read.orders, &k3.release, event, inbound)
        else {
            continue;
        };
        let binding = sha256(&k3.packaged.manifest.service_binding.to_canonical());
        // X3: the order's hosting profile is a module-route HostingProfile of the K3-admitted
        // manifest.
        let profiled = k3
            .packaged
            .manifest
            .hosting_profile(&order.hosting_profile_sha256)
            .is_some_and(|p| p.route == Route::Module);
        let associated = profiled
            && associations.iter().any(|(id, profile, name, b, pair)| {
                *id == order.release_id
                    && *profile == order.hosting_profile_sha256
                    && *name == order.provider_name
                    && *b == binding
                    && *pair == (order.module_release_id, order.module_generation)
            });
        let retired = k3.retire_at.is_some_and(|at| now >= at)
            || retiring.get(&release_id).is_some_and(|at| now >= *at);
        let n = order.order;
        out.push(Facts {
            buyer: buyer(read, &k3.release, &order.lease),
            order,
            seller_wallet,
            serving,
            retired,
            admitted: associated,
            recorded: recorded.get(&n).copied(),
            // The original TDA2 recovery from the Nitro input (C5.8) and the V12 relay are not
            // read here.
            delivery: None,
            delete: delete.get(&n).copied(),
            deleted: deleted.contains(&n),
            relay: None,
        });
    }
    out
}
