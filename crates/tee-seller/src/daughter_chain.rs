//! The chain facts of daughters, read from the events of the contracts and their parts
//! (`NetworkChain::events`), never from a caller (GOSH Sandbox §3, Interfaces
//! §§3, 4.3; market K3, K4, V2, R2, R7, V12): the K3 daughter admission and retirement, the
//! effective V2 CSP entry of a VLEK-capable release, the critical policy changes of K4, the R7
//! serving pair and hosting entry that a module purchase names, and the module delivery lineage of
//! K3 certification, R7 recording and the V12 answer.
#![forbid(unsafe_code)]

use crate::avm_events::Event;
use crate::sandbox::{address, NetworkRelease, A64};
use common::json;
use sandbox_records::crypto::{sha256, verify_strict};
use sandbox_records::{
    sbc3, AppraisalView, Checkpoint, DaughterManifest, DaughterOrder, Launch, Placement, Record,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use tee_market_api::{k1, platform, DeployCert, DeployCertFields};

/// K3 (C11.6): the daughter release events of the contract with the deployer and miner code.
pub const DAUGHTER_ADMITTED: &str = "tee.daughter_release.admitted";
pub const DAUGHTER_RETIRING: &str = "tee.daughter_release.retiring";
/// K3 (C11.6): the certification of a module daughter delivery.
pub const DAUGHTER_CERTIFIED: &str = "deploy.daughter.delivered";
/// R7 (C10.1): the order contract's daughter events.
pub const ORDER_ADMITTED: &str = "tee.daughter_order.admitted";
pub const ORDER_RETIRING: &str = "tee.daughter_order.retiring";
pub const DAUGHTER_ORDERED: &str = "deploy.daughter.ordered";
pub const DAUGHTER_RECORDED: &str = "deploy.daughter.recorded";
/// V12 (C10.2): a mode 1 TDA2 recheck at the Nitro verifier contract.
pub const DAUGHTER_RECHECKED: &str = "deploy.daughter.rechecked";
/// V12: the Nitro verifier's summary of a module answer, whose parts carry the signed answer.
pub const DEPLOY_RESULT: &str = "deploy.result";
pub const VERIFIED: &str = "tee.verified";
pub const MODULE_ACTIVE: &str = "tee.module.active_v2";
pub const RELEASE_ADMITTED: &str = "tee.release.admitted";
pub const RELEASE_RETIRING: &str = "tee.release.retiring";
/// K4: a verifier's successful native code selection.
pub const CODE_SELECTED: &str = "tee.code.selected";
pub(crate) const DEPLOY_ORDER: &str = "deploy.order";
const HOSTING: &str = "miner.order.hosting";
/// X3: the digest event of a hosting list with a daughter entry.
const HOSTING_V2: &str = "miner.order.hosting_v2";

/// The values of the exact fields `fields` (name, kind) of an event `name` of `source`, with the
/// source's full address as its one topic; `None` for any other event. No canon text fixes the
/// class of these events, so it is not compared.
pub fn values<'a>(
    event: &'a Event,
    source: &A64,
    name: &str,
    fields: &[(&str, &str)],
) -> Option<Vec<&'a str>> {
    let from = [&event.src_dapp_id[..], &event.src_account[..]].concat();
    if event.event_name != name
        || from != hex::encode(source)
        || event.topics != [hex::encode(source)]
        || event.fields.len() != fields.len()
    {
        return None;
    }
    fields
        .iter()
        .map(|(n, kind)| {
            let mut named = event.fields.iter().filter(|f| f.name == *n);
            let field = named.next()?;
            (named.next().is_none() && field.kind == *kind)
                .then_some(field.value.as_deref())
                .flatten()
        })
        .collect()
}

pub fn bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

pub fn number(text: &str) -> Option<u64> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())?
}

/// The admission of K3 `add_daughter` (Extensions X3), its nested records opened.
pub struct AddDaughter {
    pub release_id: [u8; 32],
    pub platform: String,
    pub manifest_sha256: [u8; 32],
    pub manifest: DaughterManifest,
    pub network_release: NetworkRelease,
    pub vlek_miner_release: Option<[u8; 32]>,
}

/// The admission JSON of `add_daughter`, read with the JSON code of K3 itself: each nested record is
/// a JSON value and opens from its canonical text, so exactly the texts that K3 admits open.
pub fn add_daughter(admission: &[u8]) -> Option<AddDaughter> {
    fn nested<R: Record>(v: &json::Value) -> Option<R> {
        R::from_canonical(&v.canonical()).ok()
    }
    let v = json::parse_ordered(admission)?;
    let names = [
        "release_id",
        "platform",
        "manifest_sha256",
        "manifest",
        "network_release",
    ];
    let ([release_id, platform, manifest_sha256, manifest, network_release], vlek) =
        match v.fields(names) {
            Some(fields) => (fields, None),
            None => {
                let [a, b, c, d, e] = names;
                let [a, b, c, d, e, vlek] = v.fields([a, b, c, d, e, "vlek_miner_release"])?;
                ([a, b, c, d, e], Some(vlek.hex()?))
            }
        };
    Some(AddDaughter {
        release_id: release_id.hex()?,
        platform: String::from_utf8(platform.str()?.to_vec()).ok()?,
        manifest_sha256: manifest_sha256.hex()?,
        manifest: nested(manifest)?,
        network_release: nested(network_release)?,
        vlek_miner_release: vlek,
    })
}

/// The locator of an event (Interfaces §2 Checkpoint): its block, its transaction and its `seq`.
pub fn checkpoint(event: &Event) -> Option<Checkpoint> {
    Some(Checkpoint {
        block_id: bytes(&event.block_id)?,
        transaction_id: bytes(&event.tx_hash)?,
        event_index: event.seq,
    })
}

/// The VM's event of a successful account Init (GOSH Sandbox §2).
pub const ACCOUNT_INIT: &str = "avm.account.init";

/// W1. Accept only the native event of the canonical account with a matching owner tuple.
pub fn authority_event(
    release: &NetworkRelease,
    wallet: &A64,
    event: &Event,
) -> Option<tee_market_api::wallet_account::WalletAuthorityProof> {
    use tee_market_api::{wallet_account as wa, Address};
    let f = values(
        event,
        wallet,
        wa::OPERATIONAL_KEY_EVENT,
        &[
            ("deployment_nonce", "data"),
            ("generation", "u64"),
            ("migrate_boosts", "u64"),
            ("operational_key", "data"),
            ("owner", "address"),
            ("version", "u64"),
            ("wallet_id", "data"),
        ],
    )?;
    if !matches!(event.kind.as_str(), "EXTERNAL" | "INTERNAL") || f[5] != "1" {
        return None;
    }
    let proof = wa::WalletAuthorityProof {
        deployment_nonce: bytes(f[0])?,
        generation: number(f[1])?,
        migrate_boosts: match f[2] {
            "0" => false,
            "1" => true,
            _ => return None,
        },
        operational_key: bytes(f[3])?,
        owner: Address(address(f[4])?),
        wallet_id: bytes(f[6])?,
    };
    (proof.canonical_wallet(&Contracts::of(release)?.shared)?.0 == *wallet).then_some(proof)
}

/// W1. A cleared slot supersedes every older signing key.
pub fn wallet_authority(
    release: &NetworkRelease,
    wallet: &A64,
    events: &[Event],
) -> Option<([u8; 32], [u8; 32], u64)> {
    let event = events
        .iter()
        .rev()
        .find(|e| e.event_name == tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT)?;
    let proof = authority_event(release, wallet, event)?;
    Some((proof.wallet_id, proof.operational_key, proof.generation))
}

/// S8.2. The rental account ID is the deployment nonce under the customer Wallet.
pub fn session_wallet_id(payer: &A64, lease: &A64) -> [u8; 32] {
    let mut nonce = [0; 32];
    nonce.copy_from_slice(&lease[..32]);
    tee_market_api::wallet_account::multisig_identity(
        tee_market_api::Address(*payer),
        &nonce,
        false,
    )
}

/// S8.2. Check the prepared identity and successful Init before the customer receives the Session.
pub fn prepared_buyer(
    release: &NetworkRelease,
    payer: &A64,
    lease: &A64,
    identity: sandbox_records::BuyerWalletIdentity,
    events: &[Event],
) -> Option<Checkpoint> {
    let sandbox_records::BuyerWalletIdentity::Stable {
        wallet_id,
        operational_key,
        generation,
    } = identity
    else {
        return None;
    };
    if generation != 1 || operational_key == [0; 32] || wallet_id != session_wallet_id(payer, lease)
    {
        return None;
    }
    buyer_wallet_init(release, &wallet_id, events)
}

/// Only the current owner-authorized key can spend. Reinstallation may advance generation.
pub fn buyer_authorized(
    release: &NetworkRelease,
    payer: &A64,
    lease: &A64,
    identity: sandbox_records::BuyerWalletIdentity,
    events: &[Event],
) -> bool {
    let sandbox_records::BuyerWalletIdentity::Stable {
        wallet_id,
        operational_key,
        ..
    } = identity
    else {
        return false;
    };
    if prepared_buyer(release, payer, lease, identity, events).is_none() {
        return false;
    }
    let Ok(wallet) = release.seller_wallet(&wallet_id) else {
        return false;
    };
    let Some((id, key, generation)) = wallet_authority(release, &wallet, events) else {
        return false;
    };
    // The Session commits the first installation. A later return to that key
    // is valid only when the original installation is in the proved history.
    id == wallet_id
        && key == operational_key
        && (generation == 1
            || generation > 1
                && events.iter().any(|event| {
                    event.event_name == tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT
                        && authority_event(release, &wallet, event).is_some_and(|first| {
                            first.wallet_id == wallet_id
                                && first.generation == 1
                                && first.operational_key == operational_key
                        })
                }))
}

/// Prove canonical deployment from the selected Wallet package and committed K1 Init bytes.
pub fn buyer_wallet_init(
    release: &NetworkRelease,
    wallet_id: &[u8; 32],
    events: &[Event],
) -> Option<Checkpoint> {
    let shared = Contracts::of(release)?.shared;
    let wallet = k1::wallet(&shared, wallet_id).0;
    let init = events.iter().find(|event| {
        event.event_name == ACCOUNT_INIT
            && event.kind == "EXTERNAL"
            && [&event.src_dapp_id[..], &event.src_account[..]].concat() == hex::encode(wallet)
            && event.field("salt", "data") == Some(&hex::encode(wallet_id))
            && event.field("package", "data") == Some(&hex::encode(shared.ids.packages.wallet))
            && event
                .field("selected_code", "data")
                .is_some_and(|v| bytes::<32>(v).is_some_and(|h| h != [0; 32]))
            && event.field("init_data_hash", "data")
                == Some(&hex::encode(sandbox_records::crypto::blake3(
                    &k1::shared_init(&shared),
                )))
    })?;
    checkpoint(init)
}

/// The network's K1 contracts of a release.
struct Contracts {
    shared: tee_market_api::Shared,
}

impl Contracts {
    fn of(release: &NetworkRelease) -> Option<Self> {
        Some(Self {
            shared: sbc3::shared(&release.network, &release.market_package_vector).ok()?,
        })
    }

    fn code_store(&self) -> A64 {
        k1::code_store(&self.shared).0
    }

    fn verifier(&self, p: u8) -> Option<A64> {
        Some(k1::verifier(&self.shared, p)?.0)
    }
}

/// R2: a `deploy.daughter.ordered` of the pinned order contract.
struct Ordered {
    lease: A64,
    module_generation: u64,
    module_release_id: [u8; 32],
    order: u64,
    provider: u16,
    release_id: [u8; 32],
    service: A64,
    wallet: A64,
}

fn ordered(event: &Event, order_contract: &A64) -> Option<Ordered> {
    if event.kind != "EXTERNAL"
        || event.event_class != crate::method_id(DAUGHTER_ORDERED).to_string()
    {
        return None;
    }
    let v = values(
        event,
        order_contract,
        DAUGHTER_ORDERED,
        &[
            ("lease", "address"),
            ("module_generation", "u64"),
            ("module_release_id", "data"),
            ("order", "u64"),
            ("provider", "u64"),
            ("release_id", "data"),
            ("service", "data"),
            ("wallet", "data"),
        ],
    )?;
    Some(Ordered {
        lease: address(v[0])?,
        module_generation: number(v[1])?,
        module_release_id: bytes(v[2])?,
        order: number(v[3])?,
        provider: number(v[4])?.try_into().ok()?,
        release_id: bytes(v[5])?,
        service: bytes(v[6])?,
        wallet: bytes(v[7])?,
    })
}

/// R2: the `deploy.daughter.terms` of an ordered daughter, the rest of what the seller signed.
struct OrderTerms {
    authorization: [u8; 64],
    hosting_profile_sha256: [u8; 32],
    lease_init_hash: [u8; 32],
    lease_nonce: [u8; 32],
    lease_owner: [u8; 32],
    ordering_wallet_id: [u8; 32],
    seller_wallet_id: [u8; 32],
    seller_generation: u64,
    seller_operational_key: [u8; 32],
    tenant_sha256: [u8; 32],
}

fn order_terms(event: &Event, order_contract: &A64) -> Option<OrderTerms> {
    let name = "deploy.daughter.terms_v2";
    let v = values(
        event.part(name)?,
        order_contract,
        name,
        &[
            ("authorization", "data"),
            ("hosting_profile_sha256", "data"),
            ("lease_init_hash", "data"),
            ("lease_nonce", "data"),
            ("lease_owner", "data"),
            ("order", "u64"),
            ("tenant_sha256", "data"),
        ],
    )?;
    let part = event.part("deploy.daughter.authority_v2")?;
    let a = values(
        part,
        order_contract,
        "deploy.daughter.authority_v2",
        &[
            ("order", "u64"),
            ("ordering_wallet_id", "data"),
            ("seller_generation", "u64"),
            ("seller_operational_key", "data"),
            ("seller_wallet_id", "data"),
        ],
    )?;
    if number(v[5])? != ordered(event, order_contract)?.order
        || a[0] != v[5]
        || part.tx_hash != event.tx_hash
        || event.part(name)?.tx_hash != event.tx_hash
    {
        return None;
    }
    let seller_generation = number(a[2])?;
    if seller_generation == 0 {
        return None;
    }
    Some(OrderTerms {
        authorization: bytes(v[0])?,
        hosting_profile_sha256: bytes(v[1])?,
        lease_init_hash: bytes(v[2])?,
        lease_nonce: bytes(v[3])?,
        lease_owner: bytes(v[4])?,
        ordering_wallet_id: bytes(a[1])?,
        seller_generation,
        seller_operational_key: bytes(a[3])?,
        seller_wallet_id: bytes(a[4])?,
        tenant_sha256: bytes(v[6])?,
    })
}

/// The number and release of an exact R2 event of the pinned order contract.
pub fn daughter_order_identity(event: &Event, order_contract: &A64) -> Option<(u64, [u8; 32])> {
    let ordered = ordered(event, order_contract)?;
    Some((ordered.order, ordered.release_id))
}

/// The rental that an R2 event of the pinned order contract names.
pub fn ordered_lease(event: &Event, order_contract: &A64) -> Option<A64> {
    Some(ordered(event, order_contract)?.lease)
}

/// The buyer order addresses that the R2 events of `orders` name.
pub fn linked_daughter_leases(order_contract: &A64, orders: &[Event]) -> Vec<A64> {
    let lease = |event| ordered_lease(event, order_contract);
    orders.iter().filter_map(lease).collect()
}

/// R2: the exact signed DaughterOrder of a `deploy.daughter.ordered` event, from its terms and the
/// provider name and price in the same transaction. The Wallet IDs name both accounts.
/// The operational key and generation authenticated at purchase verify the V2 signature.
pub fn paid_daughter_order(
    order_contract: &A64,
    orders: &[Event],
    release: &NetworkRelease,
    event: &Event,
) -> Option<(DaughterOrder, [u8; 64])> {
    let v = ordered(event, order_contract)?;
    let terms = order_terms(event, order_contract)?;
    let mut paid = orders.iter().filter_map(|e| {
        if e.block_id != event.block_id
            || e.tx_hash != event.tx_hash
            || e.kind != "EXTERNAL"
            || e.event_class != crate::method_id(DEPLOY_ORDER).to_string()
        {
            return None;
        }
        let d = values(
            e,
            order_contract,
            DEPLOY_ORDER,
            &[
                ("name", "data"),
                ("order", "u64"),
                ("price", "u128"),
                ("provider", "u64"),
                ("release_id", "data"),
                ("wallet", "data"),
            ],
        )?;
        (number(d[1])? == v.order).then_some(d)
    });
    let d = paid.next()?;
    let price: u128 = d[2].parse().ok()?;
    if paid.next().is_some() || d[2] != price.to_string() {
        return None;
    }
    let (network, vector) = (&release.network, &release.market_package_vector);
    let ordering_wallet = sbc3::wallet(network, vector, &terms.ordering_wallet_id).ok()?;
    let seller_wallet = sbc3::wallet(network, vector, &terms.seller_wallet_id).ok()?;
    let o = DaughterOrder {
        network: *network,
        order_contract: *order_contract,
        order: v.order,
        service: v.service,
        lease: v.lease,
        lease_owner: terms.lease_owner,
        lease_nonce: terms.lease_nonce,
        lease_init_hash: terms.lease_init_hash,
        ordering_wallet,
        provider: v.provider,
        provider_name: String::from_utf8(hex::decode(d[0]).ok()?).ok()?,
        hosting_profile_sha256: terms.hosting_profile_sha256,
        tenant_sha256: terms.tenant_sha256,
        release_id: v.release_id,
        module_release_id: v.module_release_id,
        module_generation: v.module_generation,
        price,
    };
    let matches = v.wallet == ordering_wallet
        && number(d[3])? == u64::from(o.provider)
        && bytes(d[4])? == o.release_id
        && bytes(d[5])? == ordering_wallet
        && o.service == crate::sandbox::service_address(release, &terms.seller_wallet_id).ok()?
        && o.lease
            == sbc3::order_address(
                &release.order_package,
                &o.lease_owner,
                &o.lease_nonce,
                &o.lease_init_hash,
            )
        && verify_strict(
            &terms.seller_operational_key,
            &sha256(
                &sandbox_records::DaughterOrderV2 {
                    order: o.clone(),
                    seller_wallet_id: terms.seller_wallet_id,
                    ordering_wallet_id: terms.ordering_wallet_id,
                    seller_generation: terms.seller_generation,
                }
                .to_canonical(),
            ),
            &terms.authorization,
        );
    matches.then_some((o, seller_wallet))
}

/// Interfaces §4: the key of the ordering wallet that the R2 event `event` names.
pub fn ordering_signer(event: &Event, order_contract: &A64) -> Option<[u8; 32]> {
    let terms = order_terms(event, order_contract)?;
    (terms.seller_wallet_id == terms.ordering_wallet_id).then_some(terms.seller_operational_key)
}

/// M W3: the module wallets of `operator`, the newest first. The Nitro verifier's `tee.verified`
/// names the operator that called `tee.verify` and the module's wallet.
pub fn module_wallets<'a>(
    nitro: &'a A64,
    operator: &'a [u8; 32],
    verified: &'a [Event],
) -> impl Iterator<Item = A64> + 'a {
    let fields = [
        ("expires_at", "u64"),
        ("hw_identity", "data"),
        ("miner_pubkey", "data"),
        ("operator", "data"),
        ("wallet", "data"),
    ];
    verified.iter().rev().filter_map(move |event| {
        let v = values(event, nitro, VERIFIED, &fields)?;
        (bytes(v[3]).as_ref() == Some(operator)).then(|| bytes(v[4]))?
    })
}

/// M W3: the `module_pubkey` and the `release_id` of the newest of the `rows` of `wallet` if they
/// register a module of `operator`.
pub fn active_module(
    release: &NetworkRelease,
    wallet: &A64,
    operator: &[u8; 32],
    rows: &[Event],
) -> Option<([u8; 32], [u8; 32])> {
    let fields = [
        ("generation", "u64"),
        ("module_pubkey", "data"),
        ("nitro_epoch", "u64"),
        ("operator", "data"),
        ("release_id", "data"),
        ("wallet_id", "data"),
    ];
    let current = rows
        .iter()
        .rev()
        .find(|row| row.event_name == MODULE_ACTIVE)?;
    let v = values(current, wallet, MODULE_ACTIVE, &fields)?;
    let (id, key, generation) = wallet_authority(release, wallet, rows)?;
    if generation != number(v[0])?
        || key == [0; 32]
        || key != bytes::<32>(v[1])?
        || id != bytes::<32>(v[5])?
    {
        return None;
    }
    (generation > 0 && v[3] == hex::encode(operator)).then_some((key, bytes(v[4])?))
}

/// The K1 contract with the deployer and miner code of `release`'s network.
pub fn code_store(release: &NetworkRelease) -> Option<A64> {
    Some(Contracts::of(release)?.code_store())
}

/// K1 code store derived from a measured GOSH id and package vector before opening a release.
pub fn pinned_code_store(network: &[u8; 32], vector: &sbc3::Vector) -> Option<A64> {
    Some(k1::code_store(&sbc3::shared(network, vector).ok()?).0)
}

/// The K1 verifier contract of `platform` (`snp`, `tdx` or `nitro`) of `release`'s network.
pub fn verifier(release: &NetworkRelease, name: &str) -> Option<A64> {
    let p = [platform::SNP, platform::TDX, platform::NITRO]
        .into_iter()
        .find(|p| platform::name(*p) == Some(name.as_bytes()))?;
    Contracts::of(release)?.verifier(p)
}

/// A daughter release as K3 admitted it (C11.6), with its latest scheduled retirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    /// `snp` or `tdx`.
    pub platform: String,
    pub manifest_sha256: [u8; 32],
    pub vlek_miner_release: Option<[u8; 32]>,
    pub retire_at: Option<u64>,
    /// Extensions X12: the checkpoints of the admission and retirement events read.
    pub facts: Vec<Checkpoint>,
}

impl Admission {
    /// Not yet effectively retired at `now` (C11.6: retirement applies from `retire_at`).
    pub fn current(&self, now: u64) -> bool {
        self.retire_at.is_none_or(|at| now < at)
    }
}

fn admission_fields<'a>(event: &'a Event, k3: &A64) -> Option<Vec<&'a str>> {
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
    values(event, k3, DAUGHTER_ADMITTED, &base)
        .or_else(|| values(event, k3, DAUGHTER_ADMITTED, &vlek))
}

/// K3 (C11.6): the admission of `release_id` from the events of the code contract `k3`,
/// in chain order; a later `tee.daughter_release.retiring` replaces the scheduled time.
pub fn admission(k3: &A64, release_id: &[u8; 32], events: &[Event]) -> Option<Admission> {
    let id = hex::encode(release_id);
    let mut admitted: Option<Admission> = None;
    for event in events {
        if let Some(v) = admission_fields(event, k3) {
            if v[2] != id {
                continue;
            }
            // K3 admits a release id once; a second admission is not a reading of K3.
            if admitted.is_some() {
                return None;
            }
            let platform = String::from_utf8(hex::decode(v[1]).ok()?).ok()?;
            admitted = Some(Admission {
                platform,
                manifest_sha256: bytes(v[0])?,
                vlek_miner_release: match v.get(3) {
                    Some(x) => Some(bytes(x)?),
                    None => None,
                },
                retire_at: None,
                facts: checkpoint(event).into_iter().collect(),
            });
        } else if let Some(v) = values(
            event,
            k3,
            DAUGHTER_RETIRING,
            &[("release_id", "data"), ("retire_at", "u64")],
        ) {
            if v[0] == id {
                let a = admitted.as_mut()?;
                a.retire_at = Some(number(v[1])?);
                a.facts.extend(checkpoint(event));
            }
        }
    }
    admitted
}

/// X14: `published_openings` of a release that is not retired at `now`.
pub fn daughter_openings(
    network: &[u8; 32],
    vector: &sbc3::Vector,
    release_id: &[u8; 32],
    events: &[Event],
    now: u64,
) -> Option<(DaughterManifest, NetworkRelease)> {
    let k3 = pinned_code_store(network, vector)?;
    if !admission(&k3, release_id, events)?.current(now) {
        return None;
    }
    published_openings(network, vector, release_id, events)
}

/// X14: open the canonical records in the original successful K3 publication, the
/// `tee.daughter_release.body` of its admission, also of a release that retired since.
pub fn published_openings(
    network: &[u8; 32],
    vector: &sbc3::Vector,
    release_id: &[u8; 32],
    events: &[Event],
) -> Option<(DaughterManifest, NetworkRelease)> {
    let k3 = pinned_code_store(network, vector)?;
    let admission = admission(&k3, release_id, events)?;
    let event = events.iter().find(|event| {
        admission_fields(event, &k3).is_some_and(|fields| bytes(fields[2]) == Some(*release_id))
    })?;
    if event.kind != "EXTERNAL" || event.event_class != "1300" {
        return None;
    }
    let input = add_daughter(&event.joined("tee.daughter_release.body")?)?;
    let (manifest, release) = (input.manifest, input.network_release);
    let designated = match &manifest.launch {
        Launch::Uki {
            vlek_miner_release, ..
        } => *vlek_miner_release,
        Launch::Dstack { .. } => None,
    };
    if input.release_id != *release_id
        || manifest.release_id != *release_id
        || input.platform != admission.platform
        || manifest.platform() != admission.platform
        || input.manifest_sha256 != admission.manifest_sha256
        || manifest.sha256() != admission.manifest_sha256
        || input.vlek_miner_release != admission.vlek_miner_release
        || designated != admission.vlek_miner_release
        || release.network != *network
        || release.market_package_vector != *vector
        || release.service_binding() != manifest.service_binding
        || release.sha256() != manifest.network_release_sha256
    {
        return None;
    }
    Some((manifest, release))
}

/// K3: the exact admission that a `tee.release.admitted` of the code contract publishes as its
/// `tee.release.body`: the text of the measurements, whose digest the event names, and the CSP ids.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleaseBody {
    pub csp_ids: Vec<String>,
    pub measurements: Box<serde_json::value::RawValue>,
    #[serde(rename = "module")]
    _module: bool,
    pub release_id: String,
}

/// K3: a `tee.release.admitted` of the code contract `k3` with its opened body.
pub struct Admitted {
    pub platform: String,
    pub release_id: [u8; 32],
    pub measurements: Vec<u8>,
    pub csp_ids: Vec<String>,
}

pub fn admitted(event: &Event, k3: &A64) -> Option<Admitted> {
    let v = values(
        event,
        k3,
        RELEASE_ADMITTED,
        &[
            ("admission", "u64"),
            ("measurements_sha256", "data"),
            ("platform", "data"),
            ("release_id", "data"),
        ],
    )?;
    let body: ReleaseBody = serde_json::from_slice(&event.joined("tee.release.body")?).ok()?;
    let measurements = body.measurements.get().as_bytes();
    (body.release_id == v[3] && bytes(v[1])? == sha256(measurements)).then_some(Admitted {
        platform: String::from_utf8(hex::decode(v[2]).ok()?).ok()?,
        release_id: bytes(v[3])?,
        measurements: measurements.to_vec(),
        csp_ids: body.csp_ids,
    })
}

/// Interfaces §3, C11.6 "Consult the fixed SNP verifier's corresponding effective V2 entry for that
/// release's CSP membership": the `csp_ids` that the latest K3 admission of the SNP miner release
/// `miner` published, not retired at `now` (V2); `None` otherwise. `used` receives the checkpoints of
/// the events of `miner` read (Extensions X12).
pub fn csp_entry(
    k3: &A64,
    miner: &[u8; 32],
    events: &[Event],
    now: u64,
    used: &mut Vec<Checkpoint>,
) -> Option<Vec<String>> {
    let (entry, retire_at) = csp_admission(k3, miner, events, used)?;
    retire_at.is_none_or(|at| now < at).then_some(entry)
}

/// `csp_entry` before its retirement check, and the time from which `miner` is retired, if K3
/// announced one.
pub fn csp_admission(
    k3: &A64,
    miner: &[u8; 32],
    events: &[Event],
    used: &mut Vec<Checkpoint>,
) -> Option<(Vec<String>, Option<u64>)> {
    let id = hex::encode(miner);
    let (mut entry, mut retire_at) = (None, None);
    for event in events {
        if let Some(release) = admitted(event, k3) {
            if release.release_id == *miner && release.platform == "snp" {
                entry = Some(release.csp_ids);
                used.extend(checkpoint(event));
            }
        } else if let Some(v) = values(
            event,
            k3,
            RELEASE_RETIRING,
            &[("release_id", "data"), ("retire_at", "u64")],
        ) {
            if v[0] == id {
                retire_at = Some(number(v[1])?);
                used.extend(checkpoint(event));
            }
        }
    }
    entry.map(|entry| (entry, retire_at))
}

/// K3: the latest `retire_at` of each miner release with a `tee.release.retiring`.
pub fn retiring(k3: &A64, events: &[Event]) -> BTreeMap<[u8; 32], u64> {
    let fields = [("release_id", "data"), ("retire_at", "u64")];
    let notices = events.iter().filter_map(|event| {
        let v = values(event, k3, RELEASE_RETIRING, &fields)?;
        Some((bytes(v[0])?, number(v[1])?))
    });
    notices.collect()
}

/// M 3.1: puts the rows `read` after the `known` ones. After missing events a read brings the later
/// rows again, which count once and stay in their order.
pub fn read_on(known: &mut Vec<Event>, read: Vec<Event>) {
    forget(known, &read);
    known.extend(read);
}

/// Removes the rows of `read` from the `known` ones.
pub fn forget(known: &mut Vec<Event>, read: &[Event]) {
    known.retain(|row| !read.contains(row));
}

/// S3: a completed repeat read must contain the previously observed rows in their
/// original order. Late archival may insert rows before the old cursor; it may
/// not remove or change a row that was already read.
pub fn extends_known<T: PartialEq>(known: &[T], current: &[T]) -> bool {
    let mut previous = known.iter();
    let mut next = previous.next();
    for row in current {
        if next == Some(row) {
            next = previous.next();
        }
    }
    next.is_none()
}

/// K4, Extensions X12: the current successful native code selection of the verifier contract
/// `verifier` (see [`selected`]) from its complete read `events` in chain order: its checkpoint and
/// its `selected_code_id`, if it selects the code `code_hash`. The current selection is the latest
/// row of `verifier` named `tee.code.selected` or `avm.account.init`; `None` without one, when that
/// row is malformed (it is never skipped for an earlier selection or the Init), or when those rows
/// are not in strictly increasing native order of transaction LT and event `seq`, which the
/// transactions of one account always are.
pub fn selection(
    verifier: &A64,
    events: &[Event],
    code_hash: &[u8; 32],
) -> Option<(Checkpoint, [u8; 32])> {
    selected(verifier, selections(verifier, events)?.pop()?, code_hash)
}

/// The Init and the later selections of `verifier` among `events`; `None` when they are not in
/// strictly increasing native order.
fn selections<'a>(verifier: &A64, events: &'a [Event]) -> Option<Vec<&'a Event>> {
    let source = hex::encode(verifier);
    let (mut rows, mut last) = (Vec::new(), None);
    for event in events {
        let from = [&event.src_dapp_id[..], &event.src_account[..]].concat();
        if from != source || ![CODE_SELECTED, ACCOUNT_INIT].contains(&event.event_name.as_str()) {
            continue;
        }
        let at = (number(&event.lt)?, event.seq);
        if last.is_some_and(|last| last >= at) {
            return None;
        }
        last = Some(at);
        rows.push(event);
    }
    Some(rows)
}

/// K1: the package of the code `code_hash`, which takes nothing of the descriptor.
pub fn package(code_hash: &[u8; 32]) -> [u8; 32] {
    tee_market_api::k1::child_code(code_hash, &[0; 32]).package_id
}

/// The package of the code that the view's Init or later selection `data` of a verifier names.
pub fn selected_package(data: &serde_json::Value) -> Option<[u8; 32]> {
    match data["package"].as_str() {
        Some(package) => bytes(package),
        None => Some(package(&bytes(data["code_hash"].as_str()?)?)),
    }
}

/// Whether the Init or the later selection `event` of `verifier` selects the code `code_hash`: an
/// Init names the code's package (K1: the BLAKE3 of its tag and the code hash), a later selection
/// the code hash itself.
pub fn selects(verifier: &A64, event: &Event, code_hash: &[u8; 32]) -> bool {
    if event.event_name == ACCOUNT_INIT {
        let package = package(code_hash);
        let named = |f: &crate::avm_events::EventField| {
            f.name == "package" && f.kind == "data" && f.value == Some(hex::encode(package))
        };
        return event.kind == "EXTERNAL" && event.fields.iter().any(named);
    }
    let fields = [("code_hash", "data"), ("selected_code_id", "data")];
    values(event, verifier, CODE_SELECTED, &fields)
        .is_some_and(|v| bytes(v[0]) == Some(*code_hash) && bytes::<32>(v[1]).is_some())
}

/// K4: independently open every selection in the fixed Nitro verifier's complete native
/// history, retaining effective critical epochs across subsequent noncritical selections.
/// A public executable authenticates nothing until its BLAKE3 is the CodeHash that the selection's
/// event names, an Init by the package of that code.
/// Missing Init, malformed selection, unavailable opening or regressing order refuses authority.
pub fn nitro_epoch<'a>(
    release: &NetworkRelease,
    events: &[Event],
    executables: impl IntoIterator<Item = &'a [u8]>,
    now: u64,
) -> Option<u64> {
    let nitro = verifier(release, "nitro")?;
    let executables: Vec<_> = executables
        .into_iter()
        .map(|wasm| (wasm, tee_market_api::blake3::hash(wasm)))
        .collect();
    let mut epoch = 0;
    let mut initialized = false;
    for event in selections(&nitro, events)? {
        if event.event_name == ACCOUNT_INIT {
            if initialized {
                return None;
            }
            initialized = true;
        } else if !initialized {
            return None;
        }
        let (wasm, hash) = executables
            .iter()
            .find(|(_, hash)| selects(&nitro, event, hash))?;
        let opening = crate::policy_opening::policy_opening(wasm, hash)?;
        let mut scope = opening.scope.split(':');
        let platform = scope.next()?;
        let product = scope.next()?;
        let hosting = scope.next()?;
        if scope.next().is_some()
            || hosting.is_empty()
            || product.is_empty()
            || !["nitro", "snp", "tdx"].contains(&platform)
            || (platform == "nitro" && product != "*")
        {
            return None;
        }
        if opening.critical && platform == "nitro" && opening.effective_at <= now {
            epoch = epoch.max(opening.effective_at);
        }
    }
    initialized.then_some(epoch)
}

/// Extensions X12: the checkpoint and the `selected_code_id` of the `event` of the verifier contract
/// `verifier` that selects the code `code_hash`: a `tee.code.selected{code_hash,selected_code_id}`,
/// or the initial selection, the VM-generated `avm.account.init`.
fn selected(verifier: &A64, event: &Event, code_hash: &[u8; 32]) -> Option<(Checkpoint, [u8; 32])> {
    let source = [&event.src_dapp_id[..], &event.src_account[..]].concat();
    if source != hex::encode(verifier) || !selects(verifier, event, code_hash) {
        return None;
    }
    let field = match &event.event_name[..] {
        ACCOUNT_INIT => "selected_code",
        _ => "selected_code_id",
    };
    Some((checkpoint(event)?, bytes(event.field(field, "data")?)?))
}

/// Extensions X12: `view` names exactly the facts of the chain: its one policy is the platform verifier
/// `verifier`'s selection among `selections` with the same selected code and code hash,
/// and each admission is the checkpoint of an event among `facts`. The policy's
/// `policy_sha256` and the view's `decision_block` are not facts of these events.
pub fn view_holds(
    view: &AppraisalView,
    verifier: &A64,
    selections: &[Event],
    facts: &[&[Event]],
) -> bool {
    let [policy] = view.policies.as_slice() else {
        return false;
    };
    let selected = selections.iter().any(|event| {
        selected(verifier, event, &policy.code_hash)
            == Some((policy.selection, policy.selected_code_id))
    });
    let facts: Vec<Checkpoint> = facts
        .iter()
        .flat_map(|f| f.iter())
        .filter_map(checkpoint)
        .collect();
    policy.verifier == *verifier && selected && view.admissions.iter().all(|a| facts.contains(a))
}

/// One `miner.order.hosting` entry (R1), with the X3 profile digest of a daughter entry.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hosting {
    pub number: u16,
    pub name: String,
    pub price: u128,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_sha256: Option<String>,
}

/// X3: the hosting list of a `miner.order.hosting_v2{hosting_sha256}`, its
/// `miner.order.hosting_list`: SHA-256 of its exact compact array is the digest.
fn hosting_v2(digest: &str, event: &Event) -> Option<Vec<Hosting>> {
    let list = event.joined("miner.order.hosting_list")?;
    (hex::encode(sha256(&list)) == digest)
        .then(|| serde_json::from_slice(&list).ok())
        .flatten()
}

/// What the module operator's order contract shows for a new daughter purchase (C15.7, R7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Serving {
    /// The latest R7-admitted module pair.
    pub module_release_id: [u8; 32],
    pub module_generation: u64,
    /// The checked next R2 order number.
    pub next_order: u64,
    /// The current hosting list.
    pub hosting: Vec<Hosting>,
    /// X3/R7: the installed associations of the release, each a hosting profile, its provider
    /// name and the serving module release and generation it was admitted for.
    pub associations: Vec<([u8; 32], String, [u8; 32], u64)>,
}

/// C15.7, C15.8: from the events of the order contract `order_contract` in chain order, the
/// newest admitted serving pair, the next order number and the current hosting list, when R7
/// installed `release_id` with exactly the release's ServiceBinding and it is not retired at `now`.
pub fn serving(
    release: &NetworkRelease,
    order_contract: &A64,
    release_id: &[u8; 32],
    events: &[Event],
    now: u64,
) -> Option<Serving> {
    let id = hex::encode(release_id);
    let binding = hex::encode(sha256(&release.service_binding().to_canonical()));
    let (mut installed, mut retire_at, mut pair, mut last, mut hosting) =
        (false, None, None::<([u8; 32], u64)>, 0, None);
    let mut associations = Vec::new();
    for event in events {
        if let Some(v) = values(
            event,
            order_contract,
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
            let generation = number(v[1])?;
            if v[4] == id {
                installed = v[5] == binding;
                if installed {
                    let name = String::from_utf8(hex::decode(v[3]).ok()?).ok()?;
                    associations.push((bytes(v[0])?, name, bytes(v[2])?, generation));
                }
            }
            if pair.is_none_or(|(_, g)| g < generation) {
                pair = Some((bytes(v[2])?, generation));
            }
        } else if let Some(v) = values(
            event,
            order_contract,
            ORDER_RETIRING,
            &[("release_id", "data"), ("retire_at", "u64")],
        ) {
            if v[0] == id {
                retire_at = Some(number(v[1])?);
            }
        } else if let Some(v) = values(
            event,
            order_contract,
            DEPLOY_ORDER,
            &[
                ("name", "data"),
                ("order", "u64"),
                ("price", "u128"),
                ("provider", "u64"),
                ("release_id", "data"),
                ("wallet", "data"),
            ],
        ) {
            last = number(v[1])?;
        } else if let Some(v) = values(event, order_contract, HOSTING, &[("hosting", "data")]) {
            hosting = Some(serde_json::from_slice(&hex::decode(v[0]).ok()?).ok()?);
        } else if let Some(v) = values(
            event,
            order_contract,
            HOSTING_V2,
            &[("hosting_sha256", "data")],
        ) {
            hosting = Some(hosting_v2(v[0], event)?);
        }
    }
    let (module_release_id, module_generation) = pair?;
    let next_order = last.checked_add(1)?;
    (installed && retire_at.is_none_or(|at| now < at)).then(|| Serving {
        module_release_id,
        module_generation,
        next_order,
        hosting: hosting.unwrap_or_default(),
        associations,
    })
}

/// The events that the module delivery lineage reads (Interfaces §4.3).
pub struct ModuleChain<'a> {
    /// Of the contract with the deployer and miner code (K3 certification).
    pub code_store: &'a [Event],
    /// Of the module operator's order contract (R2 order and R7 recording).
    pub order_contract: &'a [Event],
    /// Of the Nitro verifier contract (V12 answers and rechecks of the order).
    pub nitro: &'a [Event],
}

/// What K3 and the order contract both record of a module delivery.
#[derive(PartialEq, Eq)]
struct Delivery {
    answer_sha256: [u8; 32],
    image_id_sha256: [u8; 32],
    machine_id_sha256: [u8; 32],
    module_generation: u64,
    module_release_id: [u8; 32],
}

impl Delivery {
    /// The first five fields of `deploy.daughter.recorded` and `deploy.daughter.delivered`.
    fn of(v: &[&str]) -> Option<Self> {
        Some(Self {
            answer_sha256: bytes(v[0])?,
            image_id_sha256: bytes(v[1])?,
            machine_id_sha256: bytes(v[2])?,
            module_generation: number(v[3])?,
            module_release_id: bytes(v[4])?,
        })
    }
}

/// The authenticated module delivery of one daughter order (GOSH Sandbox §3, Interfaces §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lineage {
    pub certification: Checkpoint,
    pub recording: Checkpoint,
    pub machine: Checkpoint,
    /// The seller mining wallet key (Interfaces §4.2 assignment co-signer).
    pub ordering_signer: [u8; 32],
    /// SHA-256 of the signed mode 0 TDA2 answer.
    pub answer_sha256: [u8; 32],
    pub machine_id_sha256: [u8; 32],
    /// H(Boot) that the signed TDA2 commits.
    pub boot_sha256: [u8; 32],
    /// The machine's address in the signed answer, the box of the ordering wallet (T §22.6).
    pub address: Vec<u8>,
    /// The `hw_identity` of the delivery.
    pub hw_identity: [u8; 32],
    /// The `hw_identity` of the latest accepted answer of the order: the delivery or a recheck.
    pub current_hw_identity: [u8; 32],
    /// W4 stamp of the latest qualifying accepted answer, not the original historical certificate.
    pub current_nitro_epoch: u64,
    pub current_answer: Checkpoint,
    pub original_nitro_epoch: u64,
    pub original_nitro_lt: u64,
    pub daughter_release: [u8; 32],
    pub module_generation: u64,
    /// The signed time of the delivery; a recheck counts only when its own is strictly later.
    pub deployed_at: u64,
    /// The block time of the order (R2); every answer to it is later.
    pub ordered_at: u64,
}

/// The fixed fields of a TDA2 answer (T C6.1): the TDA1 head and the inserted daughter fields.
/// The Nitro verifier contract decoded and checked the whole answer before forwarding it (V12).
struct Tda2 {
    module_pubkey: [u8; 32],
    module_release_id: [u8; 32],
    wallet: A64,
    order: u64,
    order_contract: A64,
    provider: u16,
    release_id: [u8; 32],
    generation: u64,
    mode: u8,
    original: [u8; 32],
    boot: [u8; 32],
}

const HEAD: usize = 4 + 32 + 32 + 64 + 8 + 4;
/// The end of the inserted daughter fields.
const TDA2_FIELDS: usize = HEAD + 64 + 2 + 32 + 8 + 1 + 32 + 32;

fn tda2(a: &[u8]) -> Option<Tda2> {
    let at = |from: usize, len: usize| a.get(from..from + len);
    if a.get(..4)? != b"TDA2" {
        return None;
    }
    Some(Tda2 {
        module_pubkey: at(4, 32)?.try_into().ok()?,
        module_release_id: at(36, 32)?.try_into().ok()?,
        wallet: at(68, 64)?.try_into().ok()?,
        order: u64::from_be_bytes(at(132, 8)?.try_into().ok()?),
        order_contract: at(HEAD, 64)?.try_into().ok()?,
        provider: u16::from_be_bytes(at(HEAD + 64, 2)?.try_into().ok()?),
        release_id: at(HEAD + 66, 32)?.try_into().ok()?,
        generation: u64::from_be_bytes(at(HEAD + 98, 8)?.try_into().ok()?),
        mode: *a.get(HEAD + 106)?,
        original: at(HEAD + 107, 32)?.try_into().ok()?,
        boot: at(HEAD + 139, 32)?.try_into().ok()?,
    })
}

/// The success body of a signed TDA answer after its daughter fields (T §22.6): the deployment
/// certificate and the address box of the machine.
fn success(a: &[u8]) -> Option<(DeployCertFields, &[u8])> {
    fn string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (n, tail) = rest.split_first()?;
        let value = tail.get(..usize::from(*n))?;
        *rest = &tail[value.len()..];
        Some(value)
    }
    let (failures, mut rest) = a.get(TDA2_FIELDS..)?.split_first()?;
    for _ in 0..*failures {
        rest = rest.get(1..)?;
        string(&mut rest)?;
    }
    let (_, tail) = rest.split_first().filter(|(kind, _)| **kind == 0)?;
    let (certificate, mut rest) = tail.split_at_checked(tee_market_api::DEPLOY_CERT_LEN)?;
    string(&mut rest)?;
    let address = string(&mut rest)?;
    let certificate = DeployCert(certificate.try_into().ok()?).fields()?;
    Some((certificate, address))
}

/// A successful module answer that the Nitro verifier contract accepted (V12).
struct Accepted {
    answer: Vec<u8>,
    digest: [u8; 32],
    tda2: Tda2,
    certificate: DeployCertFields,
    nitro_epoch: u64,
    address: Vec<u8>,
}

/// A paid R2 order as its answers name it.
struct Paid {
    contract: A64,
    order: u64,
    wallet: A64,
    provider: u16,
}

impl Paid {
    fn at(release: &NetworkRelease, placement: &Placement) -> Option<Self> {
        let Placement::Module {
            module_operator,
            order,
            ordering_wallet,
            provider,
            ..
        } = placement
        else {
            return None;
        };
        let (network, vector) = (&release.network, &release.market_package_vector);
        Some(Self {
            contract: sbc3::operator_order(network, vector, module_operator).ok()?,
            order: *order,
            wallet: *ordering_wallet,
            provider: *provider,
        })
    }
}

const ANSWER: &str = "deploy.answer_v2";

/// V12: the signed answer of a `deploy.result`, `deploy.daughter.rechecked` or
/// `deploy.delete.result` and its signature, from its `deploy.answer` parts.
pub fn signed_answer(event: &Event) -> Option<(Vec<u8>, [u8; 64])> {
    let submitted = event.parts.iter().find(|e| e.event_name == ANSWER)?;
    let id = bytes::<32>(submitted.field("module_wallet_id", "data")?)?;
    let generation = number(submitted.field("generation", "u64")?)?;
    if generation == 0
        || id == [0; 32]
        || event
            .parts
            .iter()
            .filter(|e| e.event_name == ANSWER)
            .any(|p| {
                p.tx_hash != event.tx_hash
                    || [
                        "module_wallet_id",
                        "operator",
                        "module_release_id",
                        "nitro_epoch",
                        "generation",
                    ]
                    .iter()
                    .any(|name| {
                        let ty = if matches!(*name, "generation" | "nitro_epoch") {
                            "u64"
                        } else {
                            "data"
                        };
                        p.field(name, ty).is_none()
                            || p.field(name, ty) != submitted.field(name, ty)
                    })
            })
    {
        return None;
    }
    let mut answer = event.joined(ANSWER)?;
    let signature = answer.split_off(answer.len().checked_sub(64)?);
    Some((answer, signature.try_into().ok()?))
}

/// The code of an answer after a restart of the module, which fails no attempt.
pub const RESTARTED: &str = "restarted";

/// M D4: only a failure that repeating cannot cure ends a sandbox order.
pub fn given_up<'a>(failures: impl IntoIterator<Item = (u64, &'a str)>) -> bool {
    failures.into_iter().any(|(_, code)| incurable(code))
}

fn incurable(code: &str) -> bool {
    code == "order_time_exceeded"
        || code
            .strip_prefix("repeat_")
            .is_some_and(|reason| !reason.is_empty())
        || matches!(
            code,
            "provider_rejected_400"
                | "provider_rejected_401"
                | "provider_rejected_402"
                | "provider_rejected_403"
                | "provider_rejected_404"
                | "provider_rejected_422"
        )
}

/// A module's sandbox order that is not delivered and gets no further attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undelivered {
    pub operator: [u8; 32],
    pub order: u64,
    pub wallet: A64,
    /// The code of the last failed attempt.
    pub reason: String,
}

/// M D4: the given up orders in the events `results` of the Nitro verifier contract.
pub fn undelivered<'a>(
    release: &NetworkRelease,
    results: impl IntoIterator<Item = &'a Event>,
) -> Vec<Undelivered> {
    let Some(nitro) = verifier(release, "nitro") else {
        return vec![];
    };
    // The incurable failure of each order; `None` after a delivery.
    let mut orders: BTreeMap<_, Option<String>> = BTreeMap::new();
    for event in results {
        let Some(v) = values(event, &nitro, DEPLOY_RESULT, &RESULT_FIELDS) else {
            continue;
        };
        let (Some(_), Some(operator), Some(order), Some(wallet)) =
            (number(v[1]), bytes(v[7]), number(v[8]), bytes::<64>(v[10]))
        else {
            continue;
        };
        // 32 bytes, filled up with zeros.
        let code = hex::decode(v[2])
            .ok()
            .and_then(|c| String::from_utf8(c).ok());
        let code = code.map(|c| c.trim_end_matches('\0').to_owned());
        let key = (operator, order, wallet);
        match (v[5], code) {
            ("0", _) => {
                orders.insert(key, None);
            }
            ("1", Some(code)) if incurable(&code) => {
                orders.entry(key).or_insert(Some(code));
            }
            _ => {}
        }
    }
    let given_up = |((operator, order, wallet), reason): (_, Option<String>)| {
        Some(Undelivered {
            operator,
            order,
            wallet,
            reason: reason?,
        })
    };
    orders.into_iter().filter_map(given_up).collect()
}

const RESULT_FIELDS: [(&str, &str); 11] = [
    ("answer_sha256", "data"),
    ("attempt", "u64"),
    ("code", "data"),
    ("failed_ids", "data"),
    ("image_id_sha256", "data"),
    ("kind", "u64"),
    ("machine_id_sha256", "data"),
    ("operator", "data"),
    ("order", "u64"),
    ("step", "u64"),
    ("wallet", "data"),
];

/// V12: the accepted answer of `event`, a `deploy.result` of a delivery or a
/// `deploy.daughter.rechecked`, for exactly the order `paid`. Everything comes from the signed TDA2 in
/// its `deploy.answer` parts, which also name the registration of the submitting wallet (W4): the
/// order contract's operator, the module release and the Nitro epoch.
fn accepted(release: &NetworkRelease, paid: &Paid, event: &Event) -> Option<Accepted> {
    let (network, vector) = (&release.network, &release.market_package_vector);
    let nitro = verifier(release, "nitro")?;
    let (mode, digest) = if event.event_name == DEPLOY_RESULT {
        (0, values(event, &nitro, DEPLOY_RESULT, &RESULT_FIELDS)?[0])
    } else {
        let fields = [("answer_sha256", "data")];
        (1, values(event, &nitro, DAUGHTER_RECHECKED, &fields)?[0])
    };
    let (answer, signature) = signed_answer(event)?;
    let submitted = event.parts.iter().find(|p| p.event_name == ANSWER)?;
    let digest: [u8; 32] = bytes(digest)?;
    let tda2 = tda2(&answer)?;
    let (certificate, address) = success(&answer)?;
    let operator: [u8; 32] = bytes(submitted.field("operator", "data")?)?;
    let nitro_epoch = number(submitted.field("nitro_epoch", "u64")?)?;
    let address = address.to_vec();
    let holds = sbc3::operator_order(network, vector, &operator).ok()? == paid.contract
        && bytes(submitted.field("module_release_id", "data")?)? == tda2.module_release_id
        && sha256(&answer) == digest
        && verify_strict(
            &tda2.module_pubkey,
            &sha256(&tee_market_api::module_identity::preimage(
                tee_market_api::module_identity::ANSWER,
                &Contracts::of(release)?.shared,
                &bytes(submitted.field("module_wallet_id", "data")?)?,
                number(submitted.field("generation", "u64")?)?,
                &digest,
            )),
            &signature,
        )
        && tda2.mode == mode
        && tda2.wallet == paid.wallet
        && tda2.order == paid.order
        && tda2.order_contract == paid.contract
        && tda2.provider == paid.provider
        && certificate.module_pubkey == tda2.module_pubkey
        && certificate.module_release_id == tda2.module_release_id;
    holds.then_some(Accepted {
        digest,
        certificate,
        nitro_epoch,
        address,
        tda2,
        answer,
    })
}

/// D5, V12: the original signed TDA2 of the delivery `digest` that R7 recorded for `order`, from the
/// accepted answers `nitro` of the Nitro verifier contract.
pub fn recorded_answer(
    release: &NetworkRelease,
    order: &DaughterOrder,
    digest: &[u8; 32],
    nitro: &[Event],
) -> Option<Vec<u8>> {
    let paid = Paid {
        contract: order.order_contract,
        order: order.order,
        wallet: order.ordering_wallet,
        provider: order.provider,
    };
    let mut answers = nitro
        .iter()
        .filter_map(|event| accepted(release, &paid, event));
    let delivery = answers.find(|a| a.tda2.mode == 0 && a.digest == *digest)?;
    Some(delivery.answer)
}

/// The orders of `order_contract` in its events `rows` whose delivery R7 recorded: the number, the
/// ordering wallet and the time of the R2.
pub fn recorded_orders(order_contract: &A64, rows: &[Event]) -> Vec<(u64, A64, u64)> {
    rows.iter()
        .filter_map(|event| {
            let ordered = ordered(event, order_contract)?;
            let from = recorded_since(order_contract, ordered.order, rows)?;
            Some((ordered.order, ordered.wallet, from))
        })
        .collect()
}

/// The block time of the R2 of `order` at `order_contract` once R7 recorded its delivery, the
/// start of every read of the answers to it; `None` without a recorded delivery.
pub fn recorded_since(order_contract: &A64, order: u64, rows: &[Event]) -> Option<u64> {
    let order = order.to_string();
    let of = |name: &str| {
        rows.iter().find(|event| {
            event.event_name == name
                && [&event.src_dapp_id[..], &event.src_account[..]].concat()
                    == hex::encode(order_contract)
                && event
                    .fields
                    .iter()
                    .any(|f| f.name == "order" && f.value.as_deref() == Some(&order))
        })
    };
    of(DAUGHTER_RECORDED)?;
    Some(of(DAUGHTER_ORDERED)?.time)
}

/// GOSH Sandbox §3: the tenant frozen in the newest order of `provider` at `order_contract` whose
/// delivery R7 recorded.
pub fn recorded_tenant(order_contract: &A64, provider: u16, rows: &[Event]) -> Option<[u8; 32]> {
    rows.iter().rev().find_map(|event| {
        let ordered = ordered(event, order_contract).filter(|o| o.provider == provider)?;
        recorded_since(order_contract, ordered.order, rows)?;
        Some(order_terms(event, order_contract)?.tenant_sha256)
    })
}

/// GOSH Sandbox §3 and Interfaces §4.3: the module delivery of the daughter at `placement` for the
/// open order `lease` and the seller wallet `seller_wallet`, from the original R2 order,
/// the K3 certification, the R7 recording and the Nitro
/// verifier's `deploy.result` with its signed mode 0 TDA2. Both R7 and the answer are required, in
/// any order.
pub fn module_lineage(
    release: &NetworkRelease,
    placement: &Placement,
    daughter_release: &[u8; 32],
    lease: &A64,
    seller_wallet: &A64,
    chain: &ModuleChain<'_>,
) -> Option<Lineage> {
    let Placement::Module {
        module_operator,
        order,
        ordering_wallet,
        provider,
        hosting_profile_sha256,
    } = placement
    else {
        return None;
    };
    let contracts = Contracts::of(release)?;
    let (network, vector) = (&release.network, &release.market_package_vector);
    let oc = sbc3::operator_order(network, vector, module_operator).ok()?;
    let k3 = contracts.code_store();
    // R2/C15.7: the paid daughter order, its frozen pair, the lease, the seller key and the ordering
    // key used in the original purchase.
    let mut purchase = None;
    let mut recorded = None;
    for event in chain.order_contract {
        if let Some(v) = ordered(event, &oc).filter(|v| v.order == *order) {
            let terms = order_terms(event, &oc)?;
            if purchase.is_some()
                || v.provider != *provider
                || v.release_id != *daughter_release
                || v.wallet != *ordering_wallet
                // I:34, X3: the placement's profile is the one frozen in the R2 DaughterOrder.
                || terms.hosting_profile_sha256 != *hosting_profile_sha256
                || v.lease != *lease
                || sbc3::wallet(network, vector, &terms.seller_wallet_id).ok()? != *seller_wallet
                || sbc3::wallet(network, vector, &terms.ordering_wallet_id).ok()? != *ordering_wallet
            {
                return None;
            }
            purchase = Some((
                v.module_generation,
                v.module_release_id,
                ordering_signer(event, &oc)?,
                event.time,
            ));
        } else if let Some(v) = values(
            event,
            &oc,
            DAUGHTER_RECORDED,
            &[
                ("delivery_answer_sha256", "data"),
                ("image_id_sha256", "data"),
                ("machine_id_sha256", "data"),
                ("module_generation", "u64"),
                ("module_release_id", "data"),
                ("order", "u64"),
                ("submitting_release_id", "data"),
            ],
        ) {
            if number(v[5])? == *order {
                if recorded.is_some() {
                    return None;
                }
                recorded = Some((Delivery::of(&v[..5])?, checkpoint(event)?));
            }
        }
    }
    let (generation, module_release_id, ordering_signer, ordered_at) = purchase?;
    let (delivery, recording) = recorded?;
    if (delivery.module_generation, delivery.module_release_id) != (generation, module_release_id) {
        return None;
    }
    let answer_sha256 = delivery.answer_sha256;
    // K3/C11.6: the certification of exactly this delivery. A relay may change the authorized
    // submitting release, but both contracts name the same machine, image and module pair.
    let mut certified = None;
    for event in chain.code_store {
        let Some(v) = values(
            event,
            &k3,
            DAUGHTER_CERTIFIED,
            &[
                ("answer_sha256", "data"),
                ("image_id_sha256", "data"),
                ("machine_id_sha256", "data"),
                ("module_generation", "u64"),
                ("module_release_id", "data"),
                ("order", "u64"),
                ("order_contract", "address"),
                ("submitting_release_id", "data"),
            ],
        ) else {
            continue;
        };
        if bytes(v[0]) != Some(answer_sha256) {
            continue;
        }
        if Delivery::of(&v[..5])? != delivery || number(v[5])? != *order || address(v[6])? != oc {
            return None;
        }
        certified = Some(checkpoint(event)?);
    }
    let certification = certified?;
    let machine_id_sha256 = delivery.machine_id_sha256;
    // V12: the accepted answer that R7 recorded.
    let paid = Paid::at(release, placement)?;
    let of_order = |event: &Event| {
        Some((
            accepted(release, &paid, event)?,
            checkpoint(event)?,
            number(&event.lt)?,
        ))
    };
    let (delivery, machine, original_nitro_lt) =
        chain.nitro.iter().filter_map(of_order).find(|(a, _, _)| {
            a.digest == answer_sha256
                && a.tda2.mode == 0
                && a.tda2.original == [0; 32]
                && a.tda2.boot != [0; 32]
                && a.tda2.release_id == *daughter_release
                && a.tda2.generation == generation
                && a.tda2.module_release_id == module_release_id
                && a.certificate.machine_id_sha256 == machine_id_sha256
        })?;
    let mut lineage = Lineage {
        certification,
        recording,
        machine,
        ordering_signer,
        answer_sha256,
        machine_id_sha256,
        boot_sha256: delivery.tda2.boot,
        address: delivery.address,
        hw_identity: delivery.certificate.hw_identity,
        current_hw_identity: delivery.certificate.hw_identity,
        current_answer: machine,
        current_nitro_epoch: delivery.nitro_epoch,
        original_nitro_epoch: delivery.nitro_epoch,
        deployed_at: delivery.certificate.deployed_at,
        original_nitro_lt,
        daughter_release: *daughter_release,
        module_generation: generation,
        ordered_at,
    };
    for (at, a) in advancing_rechecks(release, &paid, &lineage, chain)? {
        lineage.current_hw_identity = a.certificate.hw_identity;
        lineage.current_answer = at;
        lineage.current_nitro_epoch = a.nitro_epoch;
    }
    Some(lineage)
}

/// Interfaces §4.4, T C6.1 mode 1: the module recheck at `checkpoint` of the delivery `lineage` for
/// the replacement Boot `boot_sha256`: the Nitro `deploy.daughter.rechecked` event with its signed
/// mode 1 TDA2, which names the original delivery answer and is signed strictly later, and that
/// answer's hardware.
pub fn recheck(
    release: &NetworkRelease,
    placement: &Placement,
    lineage: &Lineage,
    at: &Checkpoint,
    boot_sha256: &[u8; 32],
    chain: &ModuleChain<'_>,
) -> Option<[u8; 32]> {
    find_recheck(release, placement, lineage, Some(at), boot_sha256, chain).map(|(_, hw)| hw)
}

/// Extensions X12: the newest module recheck of the delivery `lineage` for the replacement Boot
/// `boot_sha256` (as [`recheck`]), its checkpoint and the machine's hardware; the parent names
/// it in the RekeyAuthorization.
pub fn rechecked(
    release: &NetworkRelease,
    placement: &Placement,
    lineage: &Lineage,
    boot_sha256: &[u8; 32],
    chain: &ModuleChain<'_>,
) -> Option<(Checkpoint, [u8; 32])> {
    find_recheck(release, placement, lineage, None, boot_sha256, chain)
}

/// Fresh rekey authorization requires the exact current effective Nitro epoch. Historical
/// replay uses `recheck`, deliberately without this current-authority restriction.
pub fn rechecked_at_epoch(
    release: &NetworkRelease,
    placement: &Placement,
    lineage: &Lineage,
    boot_sha256: &[u8; 32],
    chain: &ModuleChain<'_>,
    epoch: u64,
) -> Option<(Checkpoint, [u8; 32])> {
    let paid = Paid::at(release, placement)?;
    let (at, a) = advancing_rechecks(release, &paid, lineage, chain)?.pop()?;
    (a.nitro_epoch == epoch && a.tda2.boot == *boot_sha256)
        .then_some((at, a.certificate.hw_identity))
}

fn find_recheck(
    release: &NetworkRelease,
    placement: &Placement,
    lineage: &Lineage,
    at: Option<&Checkpoint>,
    boot_sha256: &[u8; 32],
    chain: &ModuleChain<'_>,
) -> Option<(Checkpoint, [u8; 32])> {
    let paid = Paid::at(release, placement)?;
    advancing_rechecks(release, &paid, lineage, chain)?
        .into_iter()
        .rev()
        .find_map(|(found, a)| {
            (at.is_none_or(|at| *at == found) && a.tda2.boot == *boot_sha256)
                .then_some((found, a.certificate.hw_identity))
        })
}

/// Fold the authenticated Nitro transaction sequence, never the order of query pages.
/// The measured module can issue a daughter recheck only after opening the recorded
/// R7 delivery (tee-deploy orders::original_delivery); Nitro LT supplies order within
/// the verifier, not a cross-account clock. No artificial timestamp cutoff is used.
fn advancing_rechecks(
    release: &NetworkRelease,
    paid: &Paid,
    lineage: &Lineage,
    chain: &ModuleChain<'_>,
) -> Option<Vec<(Checkpoint, Accepted)>> {
    let mut candidates = Vec::new();
    for event in chain.nitro {
        let Some(a) = accepted(release, paid, event) else {
            continue;
        };
        if a.tda2.mode != 1
            || a.tda2.original != lineage.answer_sha256
            || a.tda2.release_id != lineage.daughter_release
            || a.tda2.generation != lineage.module_generation
            || a.certificate.machine_id_sha256 != lineage.machine_id_sha256
        {
            continue;
        }
        let lt = number(&event.lt)?;
        if lt <= lineage.original_nitro_lt {
            continue;
        }
        let at = checkpoint(event)?;
        candidates.push(((lt, event.seq), at, a));
    }
    candidates.sort_by_key(|(position, _, _)| *position);
    let mut last_position = None;
    let mut deployed_at = lineage.deployed_at;
    let mut epoch = lineage.original_nitro_epoch;
    let mut advancing = Vec::new();
    for (position, at, a) in candidates {
        if last_position == Some(position) {
            return None;
        }
        last_position = Some(position);
        if a.certificate.deployed_at <= deployed_at || a.nitro_epoch < epoch {
            continue;
        }
        deployed_at = a.certificate.deployed_at;
        epoch = a.nitro_epoch;
        advancing.push((at, a));
    }
    Some(advancing)
}

#[cfg(test)]
#[path = "daughter_chain_tests.rs"]
pub(crate) mod tests;
