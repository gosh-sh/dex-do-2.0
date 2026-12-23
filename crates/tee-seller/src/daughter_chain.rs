//! The chain facts of daughters, read from proved events and the inbound messages of their
//! transactions (`NetworkChain::proved_events`), never from a caller (GOSH Sandbox §3, Interfaces
//! §§3, 4.3; market K3, K4, V2, R2, R7, V12): the K3 daughter admission and retirement, the
//! effective V2 CSP entry of a VLEK-capable release, the critical policy changes of K4, the R7
//! serving pair and hosting entry that a module purchase names, and the module delivery lineage of
//! K3 certification, R7 recording and the V12 answer.
#![forbid(unsafe_code)]

use crate::sandbox::{Event, Inbound, NetworkRelease, A64};
use common::json;
use sandbox_records::canon::Origin;
use sandbox_records::crypto::{sha256, verify_strict};
use sandbox_records::{
    sbc3, AppraisalView, Checkpoint, DaughterManifest, DaughterOrder, Launch, Placement, Record,
};
use serde::Deserialize;
use serde_json::Value;
use tee_market_api::{k1, platform, AddArgs, Decode, DeployCert, DeployCertFields};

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
/// V12: the Nitro verifier's summary of a module answer, whose input carries the signed answer.
pub const DEPLOY_RESULT: &str = "deploy.result";
const RELEASE_ADDED: &str = "tee.release.added";
const RELEASE_ADMITTED: &str = "tee.release.admitted";
const RELEASE_RETIRING: &str = "tee.release.retiring";
/// K4: a verifier's successful native code selection.
pub const CODE_SELECTED: &str = "tee.code.selected";
const DEPLOY_ORDER: &str = "deploy.order";
const ORDER_METHOD: &str = "miner.order.order";
const HOSTING: &str = "miner.order.hosting";
/// X3: the digest event of a hosting list with a daughter entry.
const HOSTING_V2: &str = "miner.order.hosting_v2";
const SET_HOSTING: &str = "miner.order.set_hosting";

/// The values of the exact fields `fields` (name, kind) of an event `name` of `source`, with the
/// source's full address as its one topic; `None` for any other event. No canon text fixes the
/// class of these events, so it is not compared; the proof authenticates the source, the name and
/// every field.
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

fn split(a: &A64) -> ([u8; 32], [u8; 32]) {
    (
        a[..32].try_into().expect("32 bytes"),
        a[32..].try_into().expect("32 bytes"),
    )
}

fn abi_content(body: &[u8]) -> Option<&[u8]> {
    let content = body.get(4..)?;
    (u32::try_from(content.len()).ok()?.to_le_bytes() == body[..4]).then_some(content)
}

/// The JSON object of a G12 ABI bytes body: u32le length, then the content.
pub fn abi_json(body: &[u8]) -> Option<Value> {
    match serde_json::from_slice(abi_content(body)?).ok()? {
        Value::Object(o) => Some(Value::Object(o)),
        _ => None,
    }
}

/// The input of K3 `add_daughter` (Extensions X3), its nested records opened.
pub struct AddDaughter {
    pub release_id: [u8; 32],
    pub platform: String,
    pub manifest_sha256: [u8; 32],
    pub manifest: DaughterManifest,
    pub network_release: NetworkRelease,
    pub vlek_miner_release: Option<[u8; 32]>,
}

/// The `add_daughter` body, read with the JSON code of K3 itself: each nested record is a JSON
/// value and opens from its canonical text, so exactly the texts that K3 admits open.
pub fn add_daughter(body: &[u8]) -> Option<AddDaughter> {
    fn nested<R: Record>(v: &json::Value) -> Option<R> {
        R::from_canonical(&v.canonical()).ok()
    }
    let v = json::abi(body)?;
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

fn json_hex<const N: usize>(v: &Value, key: &str) -> Option<[u8; N]> {
    bytes(v.get(key)?.as_str()?)
}

/// The locator of a proved event (Interfaces §2 Checkpoint): its block, transaction and canonical
/// native block-log index, which the proof found with its transaction's inbound message.
pub fn checkpoint(event: &Event, inbound: &Inbound) -> Option<Checkpoint> {
    Some(Checkpoint {
        block_id: bytes(&event.block_id)?,
        transaction_id: bytes(&event.tx_hash)?,
        event_index: inbound.event_index,
    })
}

/// The VM's event of a successful account Init (GOSH Sandbox §2).
pub const ACCOUNT_INIT: &str = "avm.account.init";

/// Interfaces §4.3 buyer_wallet_init: the locator of the VM-generated successful
/// `avm.account.init` of the canonical K1 inference wallet of `buyer_wallet_pubkey`, from the
/// original authenticated external deploy signed with that key, among that wallet's proven events;
/// `None` without it.
pub fn buyer_wallet_init(
    release: &NetworkRelease,
    buyer_wallet_pubkey: &[u8; 32],
    events: &[(Event, Inbound)],
) -> Option<Checkpoint> {
    let wallet = sbc3::wallet(
        &release.network,
        &release.market_package_vector,
        buyer_wallet_pubkey,
    )
    .ok()?;
    let source = hex::encode(wallet);
    let (dapp, account) = wallet.split_at(32);
    let destination = (dapp.try_into().ok()?, account.try_into().ok()?);
    let (event, inbound) = events.iter().find(|(e, i)| {
        e.event_name == ACCOUNT_INIT
            && [&e.src_dapp_id[..], &e.src_account[..]].concat() == source
            && i.deploy
            && i.source.is_none()
            && i.signer == Some(*buyer_wallet_pubkey)
            && i.destination == destination
    })?;
    checkpoint(event, inbound)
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

fn ordered_fields<'a>(event: &'a Event, order_contract: &A64) -> Option<Vec<&'a str>> {
    if event.kind != "EXTERNAL"
        || event.event_class != crate::method_id(DAUGHTER_ORDERED).to_string()
    {
        return None;
    }
    values(
        event,
        order_contract,
        DAUGHTER_ORDERED,
        &[
            ("module_generation", "u64"),
            ("module_release_id", "data"),
            ("order", "u64"),
            ("provider", "u64"),
            ("release_id", "data"),
            ("service", "data"),
            ("wallet", "data"),
        ],
    )
}

/// The number and release of an exact R2 event of the pinned order contract.
pub fn daughter_order_identity(event: &Event, order_contract: &A64) -> Option<(u64, [u8; 32])> {
    let fields = ordered_fields(event, order_contract)?;
    Some((number(fields[2])?, bytes(fields[4])?))
}

/// The R2 call body (`miner.order.order`, daughter form).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrderArgs {
    provider: u16,
    provider_name: String,
    hosting_profile_sha256: String,
    tenant_sha256: String,
    release_id: String,
    service: String,
    lease: String,
    lease_owner: String,
    lease_nonce: String,
    lease_init_hash: String,
    seller_pubkey: String,
    ordering_pubkey: String,
    module_release_id: String,
    module_generation: u64,
    service_binding: Value,
    authorization: String,
}

fn order_args(inbound: &Inbound) -> Option<OrderArgs> {
    if inbound.deploy || inbound.method_id != crate::method_id(ORDER_METHOD) {
        return None;
    }
    serde_json::from_slice(abi_content(&inbound.body)?).ok()
}

/// The buyer order addresses that the R2 inputs of `orders` link.
pub fn linked_daughter_leases(order_contract: &A64, orders: &[(Event, Inbound)]) -> Vec<A64> {
    orders
        .iter()
        .filter(|(event, _)| ordered_fields(event, order_contract).is_some())
        .filter_map(|(_, inbound)| bytes(&order_args(inbound)?.lease))
        .collect()
}

/// R2: the exact signed DaughterOrder of a `deploy.daughter.ordered` event, from the
/// transaction's R2 input and the price of its linked `deploy.order`, with the seller wallet
/// derived from `seller_pubkey`; `None` unless the seller key's strict signature over
/// H(DaughterOrder) holds and the event names the same order.
pub fn paid_daughter_order(
    order_contract: &A64,
    orders: &[(Event, Inbound)],
    release: &NetworkRelease,
    event: &Event,
    inbound: &Inbound,
) -> Option<(DaughterOrder, [u8; 64])> {
    let v = ordered_fields(event, order_contract)?;
    let a = order_args(inbound)?;
    let order = number(v[2])?;
    let mut paid = orders.iter().filter_map(|(e, input)| {
        if e.block_id != event.block_id
            || e.tx_hash != event.tx_hash
            || input.hash != inbound.hash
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
        (number(d[1])? == order).then_some(d)
    });
    let d = paid.next()?;
    let price: u128 = d[2].parse().ok()?;
    if paid.next().is_some() || d[2] != price.to_string() {
        return None;
    }
    let (network, vector) = (&release.network, &release.market_package_vector);
    let seller_pubkey: [u8; 32] = bytes(&a.seller_pubkey)?;
    let ordering_pubkey: [u8; 32] = bytes(&a.ordering_pubkey)?;
    let ordering_wallet = sbc3::wallet(network, vector, &ordering_pubkey).ok()?;
    let seller_wallet = sbc3::wallet(network, vector, &seller_pubkey).ok()?;
    let o = DaughterOrder {
        network: *network,
        order_contract: *order_contract,
        order,
        service: bytes(&a.service)?,
        lease: bytes(&a.lease)?,
        lease_owner: bytes(&a.lease_owner)?,
        lease_nonce: bytes(&a.lease_nonce)?,
        lease_init_hash: bytes(&a.lease_init_hash)?,
        ordering_wallet,
        provider: a.provider,
        provider_name: a.provider_name,
        hosting_profile_sha256: bytes(&a.hosting_profile_sha256)?,
        tenant_sha256: bytes(&a.tenant_sha256)?,
        release_id: bytes(&a.release_id)?,
        module_release_id: bytes(&a.module_release_id)?,
        module_generation: a.module_generation,
        price,
    };
    let matches = number(v[0])? == o.module_generation
        && bytes(v[1])? == o.module_release_id
        && number(v[3])? == u64::from(o.provider)
        && bytes(v[4])? == o.release_id
        && bytes(v[5])? == o.service
        && bytes(v[6])? == ordering_wallet
        && number(d[3])? == u64::from(o.provider)
        && bytes(d[4])? == o.release_id
        && bytes(d[5])? == ordering_wallet
        && hex::decode(d[0]).ok()? == o.provider_name.as_bytes()
        && inbound.destination == split(order_contract)
        && inbound.source == Some(split(&ordering_wallet))
        && o.service == crate::sandbox::service_address(release, &seller_pubkey).ok()?
        && o.lease
            == sbc3::order_address(
                &release.order_package,
                &o.lease_owner,
                &o.lease_nonce,
                &o.lease_init_hash,
            )
        && a.service_binding
            == serde_json::from_slice::<Value>(&release.service_binding().to_canonical()).ok()?
        && verify_strict(
            &seller_pubkey,
            &sha256(&o.to_canonical()),
            &bytes(&a.authorization)?,
        );
    matches.then_some((o, seller_wallet))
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

/// K3 (C11.6): the admission of `release_id` from the proved events of the code contract `k3`,
/// in chain order; a later `tee.daughter_release.retiring` replaces the scheduled time.
pub fn admission(
    k3: &A64,
    release_id: &[u8; 32],
    events: &[(Event, Inbound)],
) -> Option<Admission> {
    let id = hex::encode(release_id);
    let mut admitted: Option<Admission> = None;
    for (event, inbound) in events {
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
                facts: checkpoint(event, inbound).into_iter().collect(),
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
                a.facts.extend(checkpoint(event, inbound));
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
    events: &[(Event, Inbound)],
    now: u64,
) -> Option<(DaughterManifest, NetworkRelease)> {
    let k3 = pinned_code_store(network, vector)?;
    if !admission(&k3, release_id, events)?.current(now) {
        return None;
    }
    published_openings(network, vector, release_id, events)
}

/// X14: open the canonical records in the original successful K3 publication, also of a release
/// that retired since.
pub fn published_openings(
    network: &[u8; 32],
    vector: &sbc3::Vector,
    release_id: &[u8; 32],
    events: &[(Event, Inbound)],
) -> Option<(DaughterManifest, NetworkRelease)> {
    let k3 = pinned_code_store(network, vector)?;
    let admission = admission(&k3, release_id, events)?;
    let (event, inbound) = events.iter().find(|(event, _)| {
        admission_fields(event, &k3).is_some_and(|fields| bytes(fields[2]) == Some(*release_id))
    })?;
    if event.kind != "EXTERNAL"
        || event.event_class != "1300"
        || inbound.deploy
        || inbound.destination != split(&k3)
        || inbound.source != Some((*network, *network))
        || inbound.method_id != crate::method_id("code_store.add_daughter")
    {
        return None;
    }
    let input = add_daughter(&inbound.body)?;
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

/// Interfaces §3, C11.6 "Consult the fixed SNP verifier's corresponding effective V2 entry for that
/// release's CSP membership": the `csp_ids` that the latest proved K3 `add` (its
/// `tee.release.added` transaction's inbound call) sent with the SNP miner release `miner`,
/// admitted by `tee.release.admitted` and not retired at `now` (V2); `None` otherwise. `used`
/// receives the checkpoints of the events of `miner` read (Extensions X12).
pub fn csp_entry(
    k3: &A64,
    miner: &[u8; 32],
    events: &[(Event, Inbound)],
    now: u64,
    used: &mut Vec<Checkpoint>,
) -> Option<Vec<String>> {
    let id = hex::encode(miner);
    let (mut entry, mut admitted, mut retire_at) = (None, false, None);
    for (event, inbound) in events {
        if values(
            event,
            k3,
            RELEASE_ADDED,
            &[("module_release_id", "data"), ("snapshot_hash", "data")],
        )
        .is_some()
        {
            let raw = tee_market_api::codec::body_bytes(&inbound.body).ok()?;
            let add = AddArgs::from_bytes(raw).ok()?;
            if add
                .miner_releases
                .iter()
                .any(|r| r.release.release_id == *miner && r.platform == platform::SNP)
            {
                entry = Some(if add.csp_ids.is_empty() {
                    Vec::new()
                } else {
                    serde_json::from_slice::<Vec<String>>(&add.csp_ids).ok()?
                });
                used.extend(checkpoint(event, inbound));
            }
        } else if let Some(v) = values(
            event,
            k3,
            RELEASE_ADMITTED,
            &[
                ("measurements_sha256", "data"),
                ("platform", "data"),
                ("release_id", "data"),
            ],
        ) {
            if v[2] == id && v[1] == hex::encode("snp") {
                admitted = true;
                used.extend(checkpoint(event, inbound));
            }
        } else if let Some(v) = values(
            event,
            k3,
            RELEASE_RETIRING,
            &[("release_id", "data"), ("retire_at", "u64")],
        ) {
            if v[0] == id {
                retire_at = Some(number(v[1])?);
                used.extend(checkpoint(event, inbound));
            }
        }
    }
    (admitted && retire_at.is_none_or(|at| now < at))
        .then_some(entry)
        .flatten()
}

/// S3: a completed repeat read must contain the previously observed rows in their
/// original order. Late archival may insert rows before the old cursor; it may
/// not remove or change a row that was already proved.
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
/// `verifier` (see [`selected`]) from its complete read `events` in chain order: its checkpoint,
/// its `selected_code_id` and its `code_hash`. The current selection is the latest row of
/// `verifier` named `tee.code.selected` or `avm.account.init`; `None` without one, when that row
/// is malformed (it is never skipped for an earlier selection or the Init), or when those rows
/// are not in strictly increasing native order of transaction LT and event `seq`, which the
/// transactions of one account always are.
pub fn selection(
    verifier: &A64,
    events: &[(Event, Inbound)],
) -> Option<(Checkpoint, [u8; 32], [u8; 32])> {
    let source = hex::encode(verifier);
    let (mut current, mut last) = (None, None);
    for (event, inbound) in events {
        let from = [&event.src_dapp_id[..], &event.src_account[..]].concat();
        if from != source || ![CODE_SELECTED, ACCOUNT_INIT].contains(&event.event_name.as_str()) {
            continue;
        }
        let at = (number(&event.lt)?, event.seq);
        if last.is_some_and(|last| last >= at) {
            return None;
        }
        last = Some(at);
        current = Some(selected(verifier, event, inbound));
    }
    current.flatten()
}

/// K4: independently open every selection in the fixed Nitro verifier's complete native
/// history, retaining effective critical epochs across subsequent noncritical selections.
/// A public executable authenticates nothing until its BLAKE3 equals the selected CodeHash.
/// Missing Init, malformed selection, unavailable opening or regressing order refuses authority.
pub fn nitro_epoch<'a>(
    release: &NetworkRelease,
    events: &[(Event, Inbound)],
    executables: impl IntoIterator<Item = &'a [u8]>,
    now: u64,
) -> Option<u64> {
    let nitro = verifier(release, "nitro")?;
    selection(&nitro, events)?;
    let source = hex::encode(nitro);
    let executables: Vec<_> = executables.into_iter().collect();
    let mut epoch = 0;
    let mut initialized = false;
    for (event, inbound) in events {
        if [&event.src_dapp_id[..], &event.src_account[..]].concat() != source
            || ![ACCOUNT_INIT, CODE_SELECTED].contains(&event.event_name.as_str())
        {
            continue;
        }
        if event.event_name == ACCOUNT_INIT {
            if initialized {
                return None;
            }
            initialized = true;
        } else if !initialized {
            return None;
        }
        let (_, _, hash) = selected(&nitro, event, inbound)?;
        let opening = executables
            .iter()
            .find_map(|wasm| crate::policy_opening::policy_opening(wasm, &hash))?;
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

/// Extensions X12: the code selection that the proved `event` of the verifier contract
/// `verifier` commits: a `tee.code.selected{code_hash,selected_code_id}`, or the initial
/// selection, the VM-generated `avm.account.init` with its linked deploy input to `verifier`.
fn selected(
    verifier: &A64,
    event: &Event,
    inbound: &Inbound,
) -> Option<(Checkpoint, [u8; 32], [u8; 32])> {
    let (selected_code_id, code_hash) = if event.event_name == ACCOUNT_INIT {
        let from = [&event.src_dapp_id[..], &event.src_account[..]].concat();
        let to = [inbound.destination.0, inbound.destination.1].concat();
        if from != hex::encode(verifier) || !inbound.deploy || to != verifier[..] {
            return None;
        }
        crate::sandbox::deployed_code(&inbound.body)?
    } else {
        let v = values(
            event,
            verifier,
            CODE_SELECTED,
            &[("code_hash", "data"), ("selected_code_id", "data")],
        )?;
        (bytes(v[1])?, bytes(v[0])?)
    };
    Some((checkpoint(event, inbound)?, selected_code_id, code_hash))
}

/// Extensions X12: `view` names exactly proved facts: its one policy is the platform verifier
/// `verifier`'s proved selection among `selections` with the same selected code and code hash,
/// and each admission is the checkpoint of a proved event among `facts`. The policy's
/// `policy_sha256` and the view's `decision_block` are not facts of these events.
pub fn view_holds(
    view: &AppraisalView,
    verifier: &A64,
    selections: &[(Event, Inbound)],
    facts: &[&[(Event, Inbound)]],
) -> bool {
    let [policy] = view.policies.as_slice() else {
        return false;
    };
    let selected = selections.iter().any(|(event, inbound)| {
        selected(verifier, event, inbound)
            == Some((policy.selection, policy.selected_code_id, policy.code_hash))
    });
    let proved: Vec<Checkpoint> = facts
        .iter()
        .flat_map(|f| f.iter())
        .filter_map(|(event, inbound)| checkpoint(event, inbound))
        .collect();
    policy.verifier == *verifier && selected && view.admissions.iter().all(|a| proved.contains(a))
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

/// X3: the hosting list of a `miner.order.hosting_v2{hosting_sha256}`, opened from the linked
/// `set_hosting` input of its transaction: SHA-256 of its exact compact array is the digest.
fn hosting_v2(digest: &str, inbound: &Inbound) -> Option<Vec<Hosting>> {
    if inbound.method_id != crate::method_id(SET_HOSTING) {
        return None;
    }
    let list: Vec<Hosting> =
        serde_json::from_value(abi_json(&inbound.body)?.get("hosting")?.clone()).ok()?;
    let compact = serde_json::to_vec(&list).ok()?;
    (hex::encode(sha256(&compact)) == digest).then_some(list)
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

/// C15.7, C15.8: from the proved events of the order contract `order_contract` in chain order, the
/// newest admitted serving pair, the next order number and the current hosting list, when R7
/// installed `release_id` with exactly the release's ServiceBinding and it is not retired at `now`.
pub fn serving(
    release: &NetworkRelease,
    order_contract: &A64,
    release_id: &[u8; 32],
    events: &[(Event, Inbound)],
    now: u64,
) -> Option<Serving> {
    let id = hex::encode(release_id);
    let binding = hex::encode(sha256(&release.service_binding().to_canonical()));
    let (mut installed, mut retire_at, mut pair, mut last, mut hosting) =
        (false, None, None::<([u8; 32], u64)>, 0, None);
    let mut associations = Vec::new();
    for (event, inbound) in events {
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
            hosting = Some(hosting_v2(v[0], inbound)?);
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

/// The proved events that the module delivery lineage reads (Interfaces §4.3).
pub struct ModuleChain<'a> {
    /// Of the contract with the deployer and miner code (K3 certification).
    pub code_store: &'a [(Event, Inbound)],
    /// Of the module operator's order contract (R2 order and R7 recording).
    pub order_contract: &'a [(Event, Inbound)],
    /// Of the Nitro verifier contract (V12 answers and rechecks of the order).
    pub nitro: &'a [(Event, Inbound)],
}

/// The authenticated module delivery of one daughter order (GOSH Sandbox §3, Interfaces §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lineage {
    pub certification: Checkpoint,
    pub recording: Checkpoint,
    pub machine: Checkpoint,
    /// The original dedicated ordering-wallet key (Interfaces §4.2 assignment co-signer).
    pub ordering_pubkey: [u8; 32],
    /// SHA-256 of the signed mode 0 TDA2 answer.
    pub answer_sha256: [u8; 32],
    pub machine_id_sha256: [u8; 32],
    /// H(Boot) that the signed TDA2 commits.
    pub boot_sha256: [u8; 32],
    /// The machine's address in the signed answer.
    pub endpoint: Origin,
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
/// certificate and the address of the machine.
fn success(a: &[u8]) -> Option<(DeployCertFields, &str)> {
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
    let address = std::str::from_utf8(string(&mut rest)?).ok()?;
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
    endpoint: Origin,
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

/// V12: the accepted answer of `event`, a `deploy.result` of a delivery or a
/// `deploy.daughter.rechecked`, for exactly the order `paid`. Everything comes from the signed TDA2
/// in the proved input: the `tee.deploy_answer` of the wallet of the module key that signed it,
/// under the registration of the order contract's operator, which that wallet wrote (W4).
fn accepted(
    release: &NetworkRelease,
    paid: &Paid,
    event: &Event,
    inbound: &Inbound,
) -> Option<Accepted> {
    let (network, vector) = (&release.network, &release.market_package_vector);
    let nitro = verifier(release, "nitro")?;
    let (mode, digest) = if event.event_name == DEPLOY_RESULT {
        let fields = [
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
        (0, values(event, &nitro, DEPLOY_RESULT, &fields)?[0])
    } else {
        let fields = [("answer_sha256", "data")];
        (1, values(event, &nitro, DAUGHTER_RECHECKED, &fields)?[0])
    };
    let (registration, body) = inbound
        .body
        .split_at_checked(tee_market_api::MODULE_REGISTRATION_LEN)?;
    let body = abi_json(body)?;
    let answer = hex::decode(body.get("answer")?.as_str()?).ok()?;
    let digest: [u8; 32] = bytes(digest)?;
    let signature: [u8; 64] = json_hex(&body, "answer_sig")?;
    let tda2 = tda2(&answer)?;
    let (certificate, address) = success(&answer)?;
    let module_wallet = sbc3::wallet(network, vector, &tda2.module_pubkey).ok()?;
    let operator: &[u8; 32] = registration[..32].try_into().ok()?;
    let nitro_epoch = u64::from_le_bytes(registration.get(64..72)?.try_into().ok()?);
    let holds = !inbound.deploy
        && inbound.source == Some(split(&module_wallet))
        && inbound.destination == split(&nitro)
        && inbound.method_id == crate::method_id("tee.deploy_answer")
        && sbc3::operator_order(network, vector, operator).ok()? == paid.contract
        && registration[32..64] == tda2.module_release_id
        && sha256(&answer) == digest
        && verify_strict(&tda2.module_pubkey, &digest, &signature)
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
        endpoint: Origin(address.parse().ok()?),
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
    nitro: &[(Event, Inbound)],
) -> Option<Vec<u8>> {
    let paid = Paid {
        contract: order.order_contract,
        order: order.order,
        wallet: order.ordering_wallet,
        provider: order.provider,
    };
    let of_order = |(event, inbound): &(Event, Inbound)| accepted(release, &paid, event, inbound);
    let mut answers = nitro.iter().filter_map(of_order);
    let delivery = answers.find(|a| a.tda2.mode == 0 && a.digest == *digest)?;
    Some(delivery.answer)
}

/// The orders of `order_contract` in its events `rows` whose delivery R7 recorded: the number, the
/// ordering wallet and the time of the R2.
pub fn recorded_orders(order_contract: &A64, rows: &[(Event, Inbound)]) -> Vec<(u64, A64, u64)> {
    rows.iter()
        .filter_map(|(event, _)| {
            let fields = ordered_fields(event, order_contract)?;
            let order = number(fields[2])?;
            let from = recorded_since(order_contract, order, rows)?;
            Some((order, bytes(fields[6])?, from))
        })
        .collect()
}

/// The block time of the R2 of `order` at `order_contract` once R7 recorded its delivery, the
/// start of every read of the answers to it; `None` without a recorded delivery.
pub fn recorded_since(order_contract: &A64, order: u64, rows: &[(Event, Inbound)]) -> Option<u64> {
    let order = order.to_string();
    let of = |name: &str| {
        rows.iter().map(|(event, _)| event).find(|event| {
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

/// GOSH Sandbox §3 and Interfaces §4.3: the module delivery of the daughter at `placement` for the
/// open order `lease` and the seller wallet `seller_wallet`, from the original R2 input,
/// the K3 certification with its originating Nitro notification, the R7 recording and the Nitro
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
    let nitro = contracts.verifier(platform::NITRO)?;
    let k3 = contracts.code_store();
    let release_hex = hex::encode(daughter_release);
    let order_text = order.to_string();
    // R2/C15.7: the paid daughter order, its frozen pair, and from its proved input the lease, the
    // seller key and the dedicated ordering key.
    let mut ordered = None;
    let mut recorded = None;
    for (event, inbound) in chain.order_contract {
        if let Some(v) = values(
            event,
            &oc,
            DAUGHTER_ORDERED,
            &[
                ("module_generation", "u64"),
                ("module_release_id", "data"),
                ("order", "u64"),
                ("provider", "u64"),
                ("release_id", "data"),
                ("service", "data"),
                ("wallet", "data"),
            ],
        ) {
            if v[2] != order_text {
                continue;
            }
            let body = abi_json(&inbound.body)?;
            let ordering_pubkey: [u8; 32] = json_hex(&body, "ordering_pubkey")?;
            let seller_pubkey: [u8; 32] = json_hex(&body, "seller_pubkey")?;
            if ordered.is_some()
                || inbound.source != Some(split(ordering_wallet))
                || inbound.destination != split(&oc)
                || inbound.method_id != crate::method_id("miner.order.order")
                || v[3] != provider.to_string()
                || v[4] != release_hex
                || v[6] != hex::encode(ordering_wallet)
                // I:34, X3: the placement's profile is the one frozen in the R2 DaughterOrder.
                || json_hex::<32>(&body, "hosting_profile_sha256")? != *hosting_profile_sha256
                || json_hex::<64>(&body, "lease")? != *lease
                || sbc3::wallet(network, vector, &seller_pubkey).ok()? != *seller_wallet
                || sbc3::wallet(network, vector, &ordering_pubkey).ok()? != *ordering_wallet
            {
                return None;
            }
            ordered = Some((
                number(v[0])?,
                bytes::<32>(v[1])?,
                ordering_pubkey,
                event.time,
            ));
        } else if let Some(v) = values(
            event,
            &oc,
            DAUGHTER_RECORDED,
            &[("delivery_answer_sha256", "data"), ("order", "u64")],
        ) {
            if v[1] == order_text {
                if recorded.is_some()
                    || inbound.deploy
                    || inbound.source != Some(split(&k3))
                    || inbound.destination != split(&oc)
                    || inbound.method_id != crate::method_id("miner.order.daughter_delivered")
                {
                    return None;
                }
                let notice = abi_json(&inbound.body)?;
                if notice.as_object()?.len() != 10
                    || notice.get("order")?.as_u64()? != *order
                    || json_hex::<32>(&notice, "delivery_answer_sha256")? != bytes::<32>(v[0])?
                {
                    return None;
                }
                json_hex::<32>(&notice, "submitting_release_id")?;
                recorded = Some((bytes::<32>(v[0])?, checkpoint(event, inbound)?, notice));
            }
        }
    }
    let (generation, module_release_id, ordering_pubkey, ordered_at) = ordered?;
    let (answer_sha256, recording, recording_notice) = recorded?;
    // K3/C11.6: the certification of exactly this delivery, from the fixed Nitro notification.
    let answer_hex = hex::encode(answer_sha256);
    let mut certified = None;
    for (event, inbound) in chain.code_store {
        let Some(v) = values(event, &k3, DAUGHTER_CERTIFIED, &[("answer_sha256", "data")]) else {
            continue;
        };
        if v[0] != answer_hex {
            continue;
        }
        let n = abi_json(&inbound.body)?;
        let matches = inbound.source == Some(split(&nitro))
            && inbound.destination == split(&k3)
            && inbound.method_id == crate::method_id("miner.order.daughter_delivered")
            && n.as_object()?.len() == 11
            && json_hex::<64>(&n, "order_contract")? == oc
            && n.get("order")?.as_u64()? == *order
            && json_hex::<64>(&n, "wallet")? == *ordering_wallet
            && n.get("provider")?.as_u64()? == u64::from(*provider)
            && json_hex::<32>(&n, "release_id")? == *daughter_release
            && json_hex::<32>(&n, "delivery_answer_sha256")? == answer_sha256
            && json_hex::<32>(&n, "module_release_id")? == module_release_id
            && n.get("module_generation")?.as_u64()? == generation;
        // A relay may change the authorized submitting release, but K3 authenticates and
        // forwards exactly the original certified nine-field digest. R7 must open that same
        // notice from its own proved input, not simply repeat an event digest.
        let immutable = [
            "order",
            "wallet",
            "provider",
            "release_id",
            "machine_id_sha256",
            "image_id_sha256",
            "delivery_answer_sha256",
            "module_release_id",
            "module_generation",
        ];
        if !matches
            || immutable
                .iter()
                .any(|key| recording_notice.get(*key) != n.get(*key))
        {
            return None;
        }
        certified = Some((
            json_hex::<32>(&n, "machine_id_sha256")?,
            checkpoint(event, inbound)?,
        ));
    }
    let (machine_id_sha256, certification) = certified?;
    // V12: the accepted answer that R7 recorded.
    let paid = Paid::at(release, placement)?;
    let of_order = |(event, inbound): &(Event, Inbound)| {
        Some((
            accepted(release, &paid, event, inbound)?,
            checkpoint(event, inbound)?,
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
        ordering_pubkey,
        answer_sha256,
        machine_id_sha256,
        boot_sha256: delivery.tda2.boot,
        endpoint: delivery.endpoint,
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
    for (event, inbound) in chain.nitro {
        let Some(a) = accepted(release, paid, event, inbound) else {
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
        let at = checkpoint(event, inbound)?;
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
