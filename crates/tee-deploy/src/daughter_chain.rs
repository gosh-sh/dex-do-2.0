//! The daughter facts of the module operator's order contract on the network (`TEE_Market.md`
//! K3, R2, R7; GOSH Sandbox §§2-4, Interfaces §3, Extensions X3, X14), read only from proved events
//! and the inbound messages of their transactions, never from a caller: the K3 admission of each
//! daughter release with its NetworkRelease opening, the R7 associations and serving
//! pair, each signed R2 DaughterOrder, its R7 recording and disposal, and the funded state of the
//! buyer order it links.

use crate::daughter::{BuyerOrder, Facts};
use crate::PackagedManifest;
use sandbox_records::crypto::sha256;
use sandbox_records::{DaughterManifest, NetworkRelease, Record, Route};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use tee_seller::daughter_chain::{
    abi_json, bytes, daughter_order_identity, number, paid_daughter_order, recorded_answer, values,
};
pub use tee_seller::daughter_chain::{
    linked_daughter_leases as leases, recorded_orders, DEPLOY_RESULT,
};
use tee_seller::sandbox::{self, Event, Inbound, Rent};

/// K3 (GOSH Sandbox Canon Changes §3.1, Security Protocol names).
pub const RELEASE_ADMITTED: &str = "tee.daughter_release.admitted";
pub const RELEASE_RETIRING: &str = "tee.daughter_release.retiring";
/// R7 and R2 (GOSH Sandbox Canon Changes §3.1).
pub const ORDER_ADMITTED: &str = "tee.daughter_order.admitted";
pub const ORDER_RETIRING: &str = "tee.daughter_order.retiring";
pub const ORDERED: &str = "deploy.daughter.ordered";
const RECORDED: &str = "deploy.daughter.recorded";
#[cfg(feature = "test-certificates")]
const RELEASED: &str = "deploy.daughter.released";
const DELETE_ORDER: &str = "deploy.delete.order";
const DELETE_COMPLETED: &str = "deploy.delete.completed";

/// The proved events of one account in chain order, each with its transaction's inbound message.
pub type Events = [(Event, Inbound)];

/// The Nitro verifier's answers (V12) read for each order of `recorded_orders`.
pub type Answers = BTreeMap<u64, Vec<(Event, Inbound)>>;

/// Keeps the answers of an order only with its recorded delivery among them, which `facts`
/// recovered, so that the next read repeats the others. The read also gives failed attempts and
/// rechecks, which prove nothing about the delivery. An order without facts needs no delivery.
pub fn keep_recovered(answers: &mut Answers, facts: &[Facts]) {
    let recovered = |order: u64| {
        let of_order = |f: &&Facts| f.order.order == order;
        facts
            .iter()
            .find(of_order)
            .is_none_or(|f| f.delivery.is_some())
    };
    answers.retain(|order, _| recovered(*order));
}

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
    /// The Nitro verifier's answers (V12) to the orders of `recorded_orders`.
    pub nitro: &'a Events,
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

/// The release id and the manifest digest of a proved K3 daughter admission.
fn release_admitted<'a>(event: &'a Event, code_store: &[u8; 64]) -> Option<(&'a str, &'a str)> {
    let fields = [
        ("manifest_sha256", "data"),
        ("platform", "data"),
        ("release_id", "data"),
        ("vlek_miner_release", "data"),
    ];
    let v = values(event, code_store, RELEASE_ADMITTED, &fields[..3])
        .or_else(|| values(event, code_store, RELEASE_ADMITTED, &fields))?;
    Some((v[2], v[0]))
}

/// Whether K3 admitted a packaged daughter release with another manifest than the packaged one.
pub fn manifest_mismatch(
    code_store: &[u8; 64],
    k3: &Events,
    packaged: &[PackagedManifest],
) -> bool {
    k3.iter()
        .filter_map(|(event, _)| release_admitted(event, code_store))
        .any(|(release_id, manifest_sha256)| {
            packaged.iter().any(|p| {
                release_id == hex::encode(p.manifest.release_id)
                    && bytes(manifest_sha256) != Some(p.manifest_sha256)
            })
        })
}

/// K3 `add_daughter` (Extensions X14): the packaged manifest is admitted with its digest and its
/// NetworkRelease opening hashes to the manifest's `network_release_sha256`, carries the module's
/// own package vector and the manifest's ServiceBinding.
fn admitted<'a>(read: &Read<'_>, packaged: &'a PackagedManifest) -> Option<Admitted<'a>> {
    let id = hex::encode(packaged.manifest.release_id);
    let mut found: Option<Admitted<'a>> = None;
    for (event, inbound) in read.k3 {
        if let Some((release_id, manifest_sha256)) = release_admitted(event, read.code_store) {
            if release_id != id {
                continue;
            }
            // K3 admits a release id once.
            if found.is_some() || bytes(manifest_sha256) != Some(packaged.manifest_sha256) {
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

/// Reopen an admitted K3 release for cleanup even when its artifact is out of the bundle.
fn cleanup_release(read: &Read<'_>, release_id: [u8; 32]) -> Option<(NetworkRelease, Option<u64>)> {
    let id = hex::encode(release_id);
    let mut found = None;
    for (event, inbound) in read.k3 {
        let fields = [
            ("manifest_sha256", "data"),
            ("platform", "data"),
            ("release_id", "data"),
            ("vlek_miner_release", "data"),
        ];
        if let Some(v) = values(event, read.code_store, RELEASE_ADMITTED, &fields[..3])
            .or_else(|| values(event, read.code_store, RELEASE_ADMITTED, &fields))
        {
            if v[2] != id {
                continue;
            }
            if found.is_some() {
                return None;
            }
            let body = abi_json(&inbound.body)?;
            let manifest: DaughterManifest = nested(&body, "manifest")?;
            let release: NetworkRelease = nested(&body, "network_release")?;
            if manifest.release_id != release_id
                || bytes(v[0]) != Some(manifest.sha256())
                || release.sha256() != manifest.network_release_sha256
                || release.market_package_vector[..] != *read.vector
                || release.service_binding() != manifest.service_binding
            {
                return None;
            }
            found = Some((release, None));
        } else if let Some(v) = values(
            event,
            read.code_store,
            RELEASE_RETIRING,
            &[("release_id", "data"), ("retire_at", "u64")],
        ) {
            if v[0] == id {
                found.as_mut()?.1 = Some(number(v[1])?);
            }
        }
    }
    found
}

/// R7: the order whose deletion the proved `event` completes.
fn deletion_completed(event: &Event, order_contract: &[u8; 64]) -> Option<u64> {
    let fields = [
        ("answer_sha256", "data"),
        ("order", "u64"),
        ("outcome", "u64"),
    ];
    number(values(event, order_contract, DELETE_COMPLETED, &fields)?[1])
}

/// The number of an `order` field of the proved `event` named `name`.
#[cfg(feature = "test-certificates")]
fn of_order(event: &Event, c: &[u8; 64], name: &str, other: &str) -> Option<u64> {
    number(values(event, c, name, &[(other, "data"), ("order", "u64")])?[1])
}

/// Test builds: every R2 daughter order, of any release, whose deletion R7 has not completed, and
/// whether R7 both recorded its delivery and released it. The order contract accepts the release
/// only from the exact buyer order frozen at R2, which sends it only when CLOSED; an order closed
/// before its delivery is released too, so the release alone proves no recorded delivery.
#[cfg(feature = "test-certificates")]
pub fn undisposed(order_contract: &[u8; 64], orders: &Events) -> BTreeMap<u64, bool> {
    let c = order_contract;
    let mut open = BTreeMap::new();
    for (event, _) in orders {
        if let Some((order, _)) = daughter_order_identity(event, c) {
            open.insert(order, (false, false));
        } else if let Some(order) = of_order(event, c, RECORDED, "delivery_answer_sha256") {
            open.entry(order).and_modify(|state| state.0 = true);
        } else if let Some(order) = of_order(event, c, RELEASED, "allocation") {
            open.entry(order).and_modify(|state| state.1 = true);
        } else if let Some(order) = deletion_completed(event, c) {
            open.remove(&order);
        }
    }
    let released = |(order, (recorded, released))| (order, recorded && released);
    open.into_iter().map(released).collect()
}

/// The buyer orders whose further events matter at chain time `now`: not one whose events in
/// `read` already prove its end (D5), nor one whose R2 order R7 has deleted.
pub fn open_leases(
    order_contract: &[u8; 64],
    orders: &Events,
    read: &BTreeMap<[u8; 64], Vec<(Event, Inbound)>>,
    now: u64,
) -> Vec<[u8; 64]> {
    let deleted: BTreeSet<u64> = orders
        .iter()
        .filter_map(|(event, _)| deletion_completed(event, order_contract))
        .collect();
    let ended = |lease: &[u8; 64]| {
        read.get(lease).is_some_and(|events| {
            events.iter().any(|(event, _)| {
                sandbox::lease_closed(event, lease).is_some()
                    || sandbox::lease_delivered(event, lease).is_some_and(|d| d.ends_at <= now)
            })
        })
    };
    orders
        .iter()
        .filter(|(event, _)| {
            daughter_order_identity(event, order_contract)
                .is_some_and(|(order, _)| !deleted.contains(&order))
        })
        .flat_map(|row| leases(order_contract, std::slice::from_ref(row)))
        .filter(|lease| !ended(lease))
        .collect()
}

/// GOSH Sandbox §§2, 3: the state of the funded buyer order `lease` from its proved events; unknown
/// without the proof of its creation and funding.
fn buyer(read: &Read<'_>, release: &NetworkRelease, lease: &[u8; 64]) -> BuyerOrder {
    let Some(events) = read.leases.get(lease) else {
        return BuyerOrder::Unknown;
    };
    let (mut pending, mut ends_at, mut closed) = (None, None, false);
    for (event, inbound) in events {
        if let Some(delivered) = sandbox::lease_delivered(event, lease) {
            ends_at = Some(delivered.ends_at);
        }
        closed |= sandbox::lease_closed(event, lease).is_some();
        if let Ok(v) = sandbox::verify(event, inbound, release) {
            if v.order == *lease {
                pending = Some(BuyerOrder::Pending {
                    order: v.order,
                    customer_pubkey: v.terms.customer_pubkey,
                    nonce: v.nonce,
                    init_hash: v.init_hash,
                    seller_wallet: v.terms.seller_wallet,
                    minutes: v.terms.minutes,
                    rent: v.rent,
                });
            }
        }
    }
    match (pending, ends_at) {
        (None, _) => BuyerOrder::Unknown,
        (Some(_), _) if closed => BuyerOrder::Closed,
        (Some(_), Some(ends_at)) => BuyerOrder::Active { ends_at },
        (Some(pending), None) => pending,
    }
}

/// GOSH Sandbox §2, step 3: a waiting buyer order whose current `funds`, its balance and storage
/// rent state, do not cover its delivery or are unknown at chain time `now` starts no provider
/// create. The delivery comes at most the provider's hour after the R2 order, as its seller
/// counted before it paid for that order.
pub async fn withhold_unfunded<F: Future<Output = Option<(u128, Rent)>>>(
    facts: &mut [Facts],
    now: u64,
    funds: impl Fn([u8; 64]) -> F,
) {
    for facts in facts {
        let BuyerOrder::Pending { order, rent, .. } = facts.buyer else {
            continue;
        };
        let hour = facts
            .ordered_at
            .saturating_add(sandbox::PROVIDER_RESPONSE_S);
        let delivery_s = now.max(hour);
        let funds = funds(order).await;
        if !funds.is_some_and(|(balance, s)| sandbox::funded(rent, balance, &s, delivery_s)) {
            facts.buyer = BuyerOrder::Unknown;
        }
    }
}

/// Cleanup facts of every proved R2 daughter order at chain time `now`. Provisioning also
/// requires the exact packaged, K3-admitted release and its R7 profile and serving pair.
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
        } else if let Some(order) = deletion_completed(event, c) {
            deleted.push(order);
        } else if event.event_name == ORDERED {
            ordered.push((event, inbound));
        }
    }
    let mut out = Vec::new();
    let mut cleanup = BTreeMap::new();
    for (event, inbound) in ordered {
        let Some((_, release_id)) = daughter_order_identity(event, c) else {
            continue;
        };
        let k3 = admitted
            .iter()
            .find(|a| a.packaged.manifest.release_id == release_id);
        let (release, retire_at) = if let Some(k3) = k3 {
            (&k3.release, k3.retire_at)
        } else {
            let Some((release, retire_at)) = cleanup
                .entry(release_id)
                .or_insert_with(|| cleanup_release(read, release_id))
                .as_ref()
            else {
                continue;
            };
            (release, *retire_at)
        };
        let Some((order, seller_wallet)) =
            paid_daughter_order(c, read.orders, release, event, inbound)
        else {
            continue;
        };
        let binding = sha256(&release.service_binding().to_canonical());
        // X3: provisioning needs a module-route HostingProfile in the packaged manifest.
        let profiled = k3.is_some_and(|k3| {
            k3.packaged
                .manifest
                .hosting_profile(&order.hosting_profile_sha256)
                .is_some_and(|p| p.route == Route::Module)
        });
        let associated = profiled
            && associations.iter().any(|(id, profile, name, b, pair)| {
                *id == order.release_id
                    && *profile == order.hosting_profile_sha256
                    && *name == order.provider_name
                    && *b == binding
                    && *pair == (order.module_release_id, order.module_generation)
            });
        let retired = retire_at.is_some_and(|at| now >= at)
            || retiring.get(&release_id).is_some_and(|at| now >= *at);
        let n = order.order;
        let recorded = recorded.get(&n).copied();
        let delivery =
            recorded.and_then(|digest| recorded_answer(release, &order, &digest, read.nitro));
        out.push(Facts {
            buyer: buyer(read, release, &order.lease),
            order,
            ordered_at: event.time,
            seller_wallet,
            serving,
            retired,
            admitted: associated,
            recorded,
            delivery,
            delete: delete.get(&n).copied(),
            deleted: deleted.contains(&n),
            // The V12 relay is not read here.
            relay: None,
        });
    }
    out
}
