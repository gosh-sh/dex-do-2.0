//! The chain facts of daughters, read from proved events and the inbound messages of their
//! transactions (`NetworkChain::proved_events`), never from a caller (GOSH Sandbox §3, Interfaces
//! §§3, 4.3; market K3, K4, V2, R2, R7, V12, W6): the K3 daughter admission and retirement, the
//! effective V2 CSP entry of a VLEK-capable release, the critical policy changes of K4, the R7
//! serving pair and hosting entry that a module purchase names, and the module delivery lineage of
//! K3 certification, R7 recording and W6 machine.
#![forbid(unsafe_code)]

use crate::sandbox::{Event, Inbound, NetworkRelease, A64};
use sandbox_records::crypto::{sha256, verify_strict};
use sandbox_records::{
    sbc3, AppraisalView, Checkpoint, DaughterManifest, DaughterOrder, Launch, Placement, Record,
};
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use tee_market_api::{k1, platform, AddArgs, Decode};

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
/// W6: the machine of a `deploy.order.success` at the ordering wallet.
pub const MACHINE: &str = "tee.machine";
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

/// X14: open the canonical records in the original successful K3 publication.
pub fn daughter_openings(
    network: &[u8; 32],
    vector: &sbc3::Vector,
    release_id: &[u8; 32],
    events: &[(Event, Inbound)],
    now: u64,
) -> Option<(DaughterManifest, NetworkRelease)> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AddDaughter<'a> {
        release_id: String,
        platform: String,
        manifest_sha256: String,
        vlek_miner_release: Option<String>,
        #[serde(borrow)]
        manifest: &'a RawValue,
        #[serde(borrow)]
        network_release: &'a RawValue,
    }

    let k3 = pinned_code_store(network, vector)?;
    let admission = admission(&k3, release_id, events)?;
    if !admission.current(now) {
        return None;
    }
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
    let input: AddDaughter<'_> = serde_json::from_slice(abi_content(&inbound.body)?).ok()?;
    let manifest = DaughterManifest::from_canonical(input.manifest.get().as_bytes()).ok()?;
    let release = NetworkRelease::from_canonical(input.network_release.get().as_bytes()).ok()?;
    let designated = match &manifest.launch {
        Launch::Uki {
            vlek_miner_release, ..
        } => *vlek_miner_release,
        Launch::Dstack { .. } => None,
    };
    let published_vlek = match input.vlek_miner_release {
        Some(value) => Some(bytes(&value)?),
        None => None,
    };
    if bytes(&input.release_id)? != *release_id
        || manifest.release_id != *release_id
        || input.platform != admission.platform
        || manifest.platform() != admission.platform
        || bytes(&input.manifest_sha256)? != admission.manifest_sha256
        || manifest.sha256() != admission.manifest_sha256
        || published_vlek != admission.vlek_miner_release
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
    /// Of the original ordering wallet (W6 machine).
    pub wallet: &'a [(Event, Inbound)],
    /// Of the Nitro verifier contract (V12 recheck).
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
    /// The W6 `hw_identity` of the delivery.
    pub hw_identity: [u8; 32],
    /// The `hw_identity` of the ordering wallet's latest W6 machine.
    pub current_hw_identity: [u8; 32],
}

/// The fixed fields of a TDA2 answer (T C6.1): the TDA1 head and the inserted daughter fields.
/// The Nitro verifier contract decoded and checked the whole answer before forwarding it (V12).
struct Tda2 {
    module_pubkey: [u8; 32],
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

fn tda2(a: &[u8]) -> Option<Tda2> {
    const HEAD: usize = 4 + 32 + 32 + 64 + 8 + 4;
    let at = |from: usize, len: usize| a.get(from..from + len);
    if a.get(..4)? != b"TDA2" {
        return None;
    }
    Some(Tda2 {
        module_pubkey: at(4, 32)?.try_into().ok()?,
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

/// A W6 machine event of `wallet` with its `deploy.order.success` from the Nitro verifier
/// contract `nitro`: the signed answer, its signature check and the `hw_identity`.
fn machine(
    event: &Event,
    inbound: &Inbound,
    wallet: &A64,
    nitro: &A64,
) -> Option<(Vec<u8>, [u8; 32])> {
    let v = values(
        event,
        wallet,
        MACHINE,
        &[("hw_identity", "data"), ("nitro_epoch", "u64")],
    )?;
    let body = abi_json(&inbound.body)?;
    let answer = hex::decode(body.get("answer")?.as_str()?).ok()?;
    let module_pubkey: [u8; 32] = json_hex(&body, "module_pubkey")?;
    let signature: [u8; 64] = json_hex(&body, "answer_sig")?;
    let hw: [u8; 32] = bytes(v[0])?;
    if inbound.deploy
        || inbound.source != Some(split(nitro))
        || inbound.destination != split(wallet)
        || inbound.method_id != crate::method_id("deploy.order.success")
        || json_hex::<32>(&body, "hw_identity")? != hw
        || body.get("nitro_epoch")?.as_u64()? != number(v[1])?
        || !verify_strict(&module_pubkey, &sha256(&answer), &signature)
        || tda2(&answer)?.module_pubkey != module_pubkey
    {
        return None;
    }
    Some((answer, hw))
}

/// GOSH Sandbox §3 and Interfaces §4.3: the module delivery of the daughter at `placement` for the
/// open order `lease` and the seller wallet `seller_wallet`, from the original R2 input,
/// the K3 certification with its originating Nitro notification, the R7 recording and the W6
/// machine with its signed mode 0 TDA2. Both W6 and R7 are required, in any order.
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
            ordered = Some((number(v[0])?, bytes::<32>(v[1])?, ordering_pubkey));
        } else if let Some(v) = values(
            event,
            &oc,
            DAUGHTER_RECORDED,
            &[("delivery_answer_sha256", "data"), ("order", "u64")],
        ) {
            if v[1] == order_text {
                recorded = Some((bytes::<32>(v[0])?, checkpoint(event, inbound)?));
            }
        }
    }
    let (generation, module_release_id, ordering_pubkey) = ordered?;
    let (answer_sha256, recording) = recorded?;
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
        if !matches {
            return None;
        }
        certified = Some((
            json_hex::<32>(&n, "machine_id_sha256")?,
            checkpoint(event, inbound)?,
        ));
    }
    let (machine_id_sha256, certification) = certified?;
    // W6: the machine of this signed answer at the original ordering wallet, and its latest.
    let mut delivery = None;
    let mut current = None;
    for (event, inbound) in chain.wallet {
        let Some((answer, hw)) = machine(event, inbound, ordering_wallet, &nitro) else {
            continue;
        };
        current = Some(hw);
        if sha256(&answer) != answer_sha256 {
            continue;
        }
        let t = tda2(&answer)?;
        if t.mode != 0
            || t.wallet != *ordering_wallet
            || t.order != *order
            || t.order_contract != oc
            || t.provider != *provider
            || t.release_id != *daughter_release
            || t.generation != generation
            || t.original != [0; 32]
            || t.boot == [0; 32]
        {
            return None;
        }
        delivery = Some((t.boot, hw, checkpoint(event, inbound)?));
    }
    let (boot_sha256, hw_identity, machine) = delivery?;
    Some(Lineage {
        certification,
        recording,
        machine,
        ordering_pubkey,
        answer_sha256,
        machine_id_sha256,
        boot_sha256,
        hw_identity,
        current_hw_identity: current?,
    })
}

/// Interfaces §4.4, T C6.1 mode 1: the module recheck at `checkpoint` of the delivery `lineage` for
/// the replacement Boot `boot_sha256`: the Nitro `deploy.daughter.rechecked` event and the W6
/// machine of the same signed mode 1 TDA2, which names the original delivery answer.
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
/// `boot_sha256` (as [`recheck`]), its checkpoint and the W6 machine's hardware; the parent names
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

fn find_recheck(
    release: &NetworkRelease,
    placement: &Placement,
    lineage: &Lineage,
    at: Option<&Checkpoint>,
    boot_sha256: &[u8; 32],
    chain: &ModuleChain<'_>,
) -> Option<(Checkpoint, [u8; 32])> {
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
    let contracts = Contracts::of(release)?;
    let nitro = contracts.verifier(platform::NITRO)?;
    let oc = sbc3::operator_order(
        &release.network,
        &release.market_package_vector,
        module_operator,
    )
    .ok()?;
    let machine_of = |rechecked: [u8; 32]| {
        chain.wallet.iter().find_map(|(event, inbound)| {
            let (answer, hw) = machine(event, inbound, ordering_wallet, &nitro)?;
            let t = tda2(&answer)?;
            (sha256(&answer) == rechecked
                && t.mode == 1
                && t.original == lineage.answer_sha256
                && t.boot == *boot_sha256
                && t.wallet == *ordering_wallet
                && t.order == *order
                && t.order_contract == oc
                && t.provider == *provider)
                .then_some(hw)
        })
    };
    chain.nitro.iter().rev().find_map(|(event, inbound)| {
        let v = values(
            event,
            &nitro,
            DAUGHTER_RECHECKED,
            &[("answer_sha256", "data")],
        )?;
        let found = checkpoint(event, inbound)?;
        if at.is_some_and(|at| *at != found) {
            return None;
        }
        Some((found, machine_of(bytes::<32>(v[0])?)?))
    })
}

#[cfg(test)]
#[path = "daughter_chain_tests.rs"]
mod tests;
