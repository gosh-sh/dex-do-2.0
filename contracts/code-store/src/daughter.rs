//! K3 module daughters (market K3/C11.4-C11.7, GOSH Sandbox Interfaces §§1-3):
//! the daughter release map, its operator associations, the serving module
//! generation and the delivery certifications awaiting R7 disposition.

use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::{addr, avm, internal_caller, json, Out, Result, FUEL};
use sandbox_records::{
    DaughterManifest, HostingProfile, Launch, NetworkRelease, Record, Route,
    LAUNCH_UKI as LAUNCH_UKI_NAME,
};
use tee_market_api::status;
use tee_market_api::{k1, platform, AddArgs, Decode, DecodeError, Encode, Hash, Reader};

use crate::{admitted_platform, Store, ADMIT_BATCH};

pub const ADMITTED: &str = "tee.daughter_release.admitted";
pub const RETIRING: &str = "tee.daughter_release.retiring";
pub const ALLOWED: &str = "tee.daughter_order.allowed";
pub const DELIVERED: &str = "deploy.daughter.delivered";
pub const REFUND_AUTHORIZED: &str = "deploy.daughter.refund_authorized";
pub const CALL_FAILED: &str = "tee.call.failed";

pub const ROUTE_MODULE: u8 = 0;
pub const ROUTE_DIRECT_VLEK: u8 = 1;
pub const LAUNCH_UKI: u8 = 0;
pub const LAUNCH_DSTACK: u8 = 1;

/// One immutable admitted hosting profile row of a daughter release (X3),
/// indexed by `(release_id, profile_sha256)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileRow {
    pub profile_sha256: Hash,
    pub provider_id: Vec<u8>,
    pub route: u8,
    pub platform: u8,
    pub launch: u8,
    pub adapter_release_id: Hash,
    /// The CSP id and the designated SNP miner release of a direct VLEK row.
    pub direct: Option<(Vec<u8>, Hash)>,
}

/// One K1 order contract association of a daughter release (X3): the order
/// contract and hosting profile digest with the frozen ServiceBinding digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Association {
    pub order_contract: [u8; 64],
    pub profile_sha256: Hash,
    pub binding: Hash,
}

/// One admitted daughter release with its profile rows and associations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaughterRelease {
    pub release_id: Hash,
    pub platform: u8,
    pub manifest_sha256: Hash,
    /// C11.6: SHA-256 of the canonical ServiceBinding of the admitted release opening.
    pub binding: Hash,
    pub vlek_miner_release: Option<Hash>,
    pub retire_at: Option<u64>,
    /// The leading associations already sent the current `retire_at`.
    pub notified: u32,
    pub profiles: Vec<ProfileRow>,
    pub orders: Vec<Association>,
}

impl Encode for ProfileRow {
    fn encode(&self, out: &mut Vec<u8>) {
        self.profile_sha256.encode(out);
        self.provider_id.encode(out);
        self.route.encode(out);
        self.platform.encode(out);
        self.launch.encode(out);
        self.adapter_release_id.encode(out);
        self.direct.as_ref().map(|d| d.0.clone()).encode(out);
        self.direct.as_ref().map(|d| d.1).encode(out);
    }
}

impl Decode for ProfileRow {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let profile_sha256 = r.get()?;
        let provider_id = r.get()?;
        let route = r.get()?;
        let platform = r.get()?;
        let launch = r.get()?;
        let adapter_release_id = r.get()?;
        let direct = match (r.get::<Option<Vec<u8>>>()?, r.get::<Option<Hash>>()?) {
            (Some(csp), Some(miner)) => Some((csp, miner)),
            (None, None) => None,
            _ => return Err(DecodeError::Invalid),
        };
        Ok(ProfileRow {
            profile_sha256,
            provider_id,
            route,
            platform,
            launch,
            adapter_release_id,
            direct,
        })
    }
}

impl Encode for Association {
    fn encode(&self, out: &mut Vec<u8>) {
        self.order_contract.encode(out);
        self.profile_sha256.encode(out);
        self.binding.encode(out);
    }
}

impl Decode for Association {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Association {
            order_contract: r.get()?,
            profile_sha256: r.get()?,
            binding: r.get()?,
        })
    }
}

/// A certification awaiting its R7 receipt, keyed by the full order
/// contract address, the order and the module generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    pub order_contract: [u8; 64],
    pub order: u64,
    pub module_generation: u64,
    pub digest: Hash,
    pub answer: Hash,
}

/// The mandatory daughter section that follows the retired releases.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Daughters {
    pub releases: Vec<DaughterRelease>,
    pub pending: Vec<Pending>,
}

impl Encode for DaughterRelease {
    fn encode(&self, out: &mut Vec<u8>) {
        self.release_id.encode(out);
        self.platform.encode(out);
        self.manifest_sha256.encode(out);
        self.binding.encode(out);
        self.vlek_miner_release.encode(out);
        self.retire_at.encode(out);
        self.notified.encode(out);
        self.profiles.encode(out);
        self.orders.encode(out);
    }
}

impl Decode for DaughterRelease {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let d = DaughterRelease {
            release_id: r.get()?,
            platform: r.get()?,
            manifest_sha256: r.get()?,
            binding: r.get()?,
            vlek_miner_release: r.get()?,
            retire_at: r.get()?,
            notified: r.get()?,
            profiles: r.get()?,
            orders: r.get()?,
        };
        if d.notified as usize > d.orders.len() {
            return Err(DecodeError::Invalid);
        }
        Ok(d)
    }
}

impl Encode for Pending {
    fn encode(&self, out: &mut Vec<u8>) {
        self.order_contract.encode(out);
        self.order.encode(out);
        self.module_generation.encode(out);
        self.digest.encode(out);
        self.answer.encode(out);
    }
}

impl Decode for Pending {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Pending {
            order_contract: r.get()?,
            order: r.get()?,
            module_generation: r.get()?,
            digest: r.get()?,
            answer: r.get()?,
        })
    }
}

pub(crate) const PENDING_BYTES: usize = 144;

impl Pending {
    pub(crate) fn key(&self) -> ([u8; 64], u64, u64) {
        (self.order_contract, self.order, self.module_generation)
    }
}

/// The pending list is the final state section: fixed-size sorted records
/// followed by the existing u32 count. A receipt needs no publication scan.
pub(crate) fn pending_bounds(raw: &[u8], minimum: usize) -> Option<(usize, usize)> {
    let count_at = raw.len().checked_sub(4)?;
    let count = u32::from_le_bytes(raw.get(count_at..)?.try_into().ok()?) as usize;
    let start = count_at.checked_sub(count.checked_mul(PENDING_BYTES)?)?;
    (start >= minimum).then_some((start, count))
}

/// Borrowed view of the existing canonical sorted pending footer. Validate
/// the complete ordering exactly as the owned decoder does before lookup.
pub(crate) struct PendingSlice<'a> {
    records: &'a [u8],
    count: usize,
}

impl<'a> PendingSlice<'a> {
    pub(crate) fn new(raw: &'a [u8]) -> Result<Self> {
        let (start, count) = pending_bounds(raw, 0).ok_or(status::MALFORMED)?;
        if start != 0 {
            return Err(status::MALFORMED);
        }
        let view = Self {
            records: &raw[..raw.len() - 4],
            count,
        };
        // Every full row is bounded and fixed-width. The remaining digest
        // and answer are unconstrained hashes in Pending::decode; ordering
        // depends only on the borrowed full address and two numeric values.
        // Validate every adjacent key exactly as Daughters::sorted does,
        // without materializing either unrelated hash or copying the address.
        let (rows, tail) = view.records.as_chunks::<PENDING_BYTES>();
        if !tail.is_empty() || rows.len() != count {
            return Err(status::MALFORMED);
        }
        let mut previous = None;
        for row in rows {
            let key = (
                <&[u8; 64]>::try_from(&row[..64]).unwrap(),
                u64::from_le_bytes(row[64..72].try_into().unwrap()),
                u64::from_le_bytes(row[72..80].try_into().unwrap()),
            );
            if previous.is_some_and(|p| p >= key) {
                return Err(status::MALFORMED);
            }
            previous = Some(key);
        }
        Ok(view)
    }

    fn row(&self, index: usize) -> Result<Pending> {
        let at = index.checked_mul(PENDING_BYTES).ok_or(status::MALFORMED)?;
        let bytes = self
            .records
            .get(at..at + PENDING_BYTES)
            .ok_or(status::MALFORMED)?;
        Pending::decode(&mut Reader::new(bytes)).map_err(|_| status::MALFORMED)
    }

    fn lower_bound(&self, key: ([u8; 64], u64, u64)) -> Result<usize> {
        let mut lo = 0;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.row(mid)?.key() < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    fn find(&self, key: ([u8; 64], u64, u64)) -> Result<(usize, Option<Pending>)> {
        let at = self.lower_bound(key)?;
        let row = if at < self.count {
            let candidate = self.row(at)?;
            (candidate.key() == key).then_some(candidate)
        } else {
            None
        };
        Ok((at, row))
    }

    fn contains_order(&self, source: [u8; 64], order: u64) -> Result<bool> {
        let at = self.lower_bound((source, order, 0))?;
        if at == self.count {
            return Ok(false);
        }
        let row = self.row(at)?;
        Ok(row.order_contract == source && row.order == order)
    }
}

/// A validated borrowed view of the complete daughter section. Every
/// variable-length profile and every release/association boundary is checked
/// with the same encoding rules as the owned decoder. Only the fields used
/// by ordinary delivery/turnover are retained, without copying stored data.
pub(crate) struct HotDaughters<'a> {
    releases: Vec<HotRelease<'a>>,
    pending: PendingSlice<'a>,
}
struct HotRelease<'a> {
    release_id: Hash,
    retire_at: Option<u64>,
    orders: &'a [u8],
}

impl<'a> HotDaughters<'a> {
    const ASSOCIATION_BYTES: usize = 64 + 32 + 32;

    pub(crate) fn decode(r: &mut Reader<'a>) -> core::result::Result<Self, DecodeError> {
        let count: u32 = r.get()?;
        let mut releases = Vec::new();
        for _ in 0..count {
            let release_id = r.get()?;
            // platform, manifest hash, binding hash are unconstrained fixed
            // fields in DaughterRelease::decode.
            r.bytes(1 + 32 + 32)?;
            let _: Option<Hash> = r.get()?;
            let retire_at = r.get()?;
            let notified: u32 = r.get()?;
            let profiles: u32 = r.get()?;
            for _ in 0..profiles {
                // ProfileRow::decode: hash, bytes, three fixed identifiers,
                // adapter hash, and a matched pair of optional values.
                r.bytes(32)?;
                crate::skip_data(r)?;
                r.bytes(3 + 32)?;
                let csp = match r.get::<u8>()? {
                    0 => false,
                    1 => {
                        crate::skip_data(r)?;
                        true
                    }
                    _ => return Err(DecodeError::Invalid),
                };
                if csp != r.get::<Option<Hash>>()?.is_some() {
                    return Err(DecodeError::Invalid);
                }
            }
            let orders: u32 = r.get()?;
            let bytes = (orders as usize)
                .checked_mul(Self::ASSOCIATION_BYTES)
                .ok_or(DecodeError::Invalid)?;
            let inside = r.bytes(bytes)?;
            if notified > orders {
                return Err(DecodeError::Invalid);
            }
            releases.push(HotRelease {
                release_id,
                retire_at,
                orders: inside,
            });
        }
        let remaining = r.remaining();
        let footer = r.bytes(remaining)?;
        let pending = PendingSlice::new(footer).map_err(|_| DecodeError::Invalid)?;
        Ok(Self { releases, pending })
    }

    fn release(&self, id: &Hash) -> Result<&HotRelease<'a>> {
        self.releases
            .iter()
            .find(|row| row.release_id == *id)
            .ok_or(status::MALFORMED)
    }

    // Retain the exact already measured fixed-width iterator.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn associated(&self, sender: &[u8; 64]) -> bool {
        self.releases.iter().any(|release| {
            release
                .orders
                .chunks_exact(Self::ASSOCIATION_BYTES)
                .any(|row| &row[..64] == sender)
        })
    }
}

impl Daughters {
    pub(crate) fn decode_legacy(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Self {
            releases: r.get()?,
            pending: r.get()?,
        })
    }

    pub(crate) fn legacy_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.releases.encode(&mut out);
        self.pending.encode(&mut out);
        out
    }

    pub(crate) fn sorted(&self) -> bool {
        self.pending
            .windows(2)
            .all(|rows| rows[0].key() < rows[1].key())
    }
}

impl Encode for Daughters {
    fn encode(&self, out: &mut Vec<u8>) {
        self.releases.encode(out);
        for pending in &self.pending {
            pending.encode(out);
        }
        (self.pending.len() as u32).encode(out);
    }
}

impl Decode for Daughters {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let releases = r.get()?;
        let (start, count) = pending_bounds(r.peek(r.remaining()).ok_or(DecodeError::Invalid)?, 0)
            .ok_or(DecodeError::Invalid)?;
        if start != 0 {
            return Err(DecodeError::Invalid);
        }
        let mut pending = Vec::with_capacity(count);
        for _ in 0..count {
            pending.push(r.get()?);
        }
        let _: u32 = r.get()?;
        let out = Self { releases, pending };
        if !out.sorted() {
            return Err(DecodeError::Invalid);
        }
        Ok(out)
    }
}

fn raw(a: tee_market_api::Address) -> [u8; 64] {
    a.0
}

fn object(body: &[u8]) -> Result<json::Value> {
    json::abi(body).ok_or(status::MALFORMED)
}

fn hex<const N: usize>(v: &json::Value) -> Result<[u8; N]> {
    v.hex().ok_or(status::MALFORMED)
}

fn num(v: &json::Value) -> Result<u64> {
    v.num().ok_or(status::MALFORMED)
}

fn field_count(v: &json::Value) -> usize {
    match &v.kind {
        json::Kind::Obj(f) => f.len(),
        _ => 0,
    }
}

fn data(name: &'static str, bytes: &[u8]) -> (&'static str, EventValue) {
    (name, EventValue::Data(bytes.to_vec()))
}

fn from_multisig(input: &MessageInput<'_>) -> Result<()> {
    if internal_caller(input, status::UNAUTHORIZED)? != common::dapp_root(input) {
        return Err(status::UNAUTHORIZED);
    }
    Ok(())
}

/// Every release id of a publication, module or miner, stored or not yet
/// admitted: a daughter release id never names one (one class per id).
fn published(s: &Store<'_>, id: &Hash) -> bool {
    s.releases.iter().any(|raw| {
        let mut r = Reader::new(raw);
        let mut ids = || -> core::result::Result<bool, DecodeError> {
            r.bytes(32)?;
            if r.bytes(32)? == id.as_slice() {
                return Ok(true);
            }
            crate::skip_data(&mut r)?;
            let n: u32 = r.get()?;
            for _ in 0..n {
                r.bytes(1)?;
                if r.bytes(32)? == id.as_slice() {
                    return Ok(true);
                }
                crate::skip_data(&mut r)?;
            }
            Ok(false)
        };
        ids().unwrap_or(true)
    })
}

fn release_index(s: &Store<'_>, id: &Hash) -> Result<usize> {
    s.daughters
        .releases
        .iter()
        .position(|d| d.release_id == *id)
        .ok_or(status::MALFORMED)
}

fn platform_code(name: &[u8]) -> Result<u8> {
    match name {
        b"snp" => Ok(platform::SNP),
        b"tdx" => Ok(platform::TDX),
        _ => Err(status::MALFORMED),
    }
}

/// A nested canonical typed record of the body, read from its canonical
/// bytes: anything else is refused.
fn nested<R: Record>(v: &json::Value) -> Result<R> {
    R::from_canonical(&v.canonical()).map_err(|_| status::MALFORMED)
}

/// The immutable K3 row of one admitted hosting profile.
fn row(p: &HostingProfile) -> Result<ProfileRow> {
    let (route, direct) = match &p.route {
        Route::Module => (ROUTE_MODULE, None),
        Route::DirectVlek {
            csp_id,
            vlek_miner_release,
        } => (
            ROUTE_DIRECT_VLEK,
            Some((csp_id.clone(), *vlek_miner_release)),
        ),
    };
    Ok(ProfileRow {
        profile_sha256: p.sha256(),
        provider_id: p.provider_id.as_bytes().to_vec(),
        route,
        platform: platform_code(p.platform.as_bytes())?,
        launch: if p.launch == LAUNCH_UKI_NAME {
            LAUNCH_UKI
        } else {
            LAUNCH_DSTACK
        },
        adapter_release_id: p.adapter_release_id,
        direct,
    })
}

/// `code_store.add_daughter{release_id,platform,manifest_sha256,manifest,
/// network_release,vlek_miner_release?}` (Extensions X3).
pub fn add(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    from_multisig(input)?;
    let v = object(input.message.body())?;
    const NAMES: [&str; 5] = [
        "release_id",
        "platform",
        "manifest_sha256",
        "manifest",
        "network_release",
    ];
    let (f, vlek_miner_release) = if field_count(&v) == 6 {
        let mut names = [""; 6];
        names[..5].copy_from_slice(&NAMES);
        names[5] = "vlek_miner_release";
        let all = v.fields(names).ok_or(status::MALFORMED)?;
        let mut f = [all[0]; 5];
        f.copy_from_slice(&all[..5]);
        (f, Some(hex::<32>(all[5])?))
    } else {
        (v.fields(NAMES).ok_or(status::MALFORMED)?, None)
    };
    let release_id: Hash = hex(f[0])?;
    let manifest_sha256: Hash = hex(f[2])?;
    let platform = platform_code(f[1].str().ok_or(status::MALFORMED)?)?;
    let manifest: DaughterManifest = nested(f[3])?;
    let release: NetworkRelease = nested(f[4])?;
    let designated = match &manifest.launch {
        Launch::Uki {
            vlek_miner_release, ..
        } => *vlek_miner_release,
        Launch::Dstack { .. } => None,
    };
    // The exact release opening against K3's own K1 context.
    if manifest.sha256() != manifest_sha256
        || manifest.release_id != release_id
        || platform_code(manifest.platform().as_bytes())? != platform
        || designated != vlek_miner_release
        || release.sha256() != manifest.network_release_sha256
        || release.network != s.init.gosh
        || release.market_package_vector.as_slice() != k1::shared_init(&s.init).as_slice()
        || release.service_binding() != manifest.service_binding
    {
        return Err(status::MALFORMED);
    }
    if s.daughters
        .releases
        .iter()
        .any(|d| d.release_id == release_id)
        || published(s, &release_id)
    {
        return Err(status::MALFORMED);
    }
    if let Some(miner) = &vlek_miner_release {
        if platform != platform::SNP || admitted_platform(s, miner) != Some(platform::SNP) {
            return Err(status::MALFORMED);
        }
    }
    let profiles = manifest
        .hosting_profiles
        .iter()
        .map(row)
        .collect::<Result<Vec<_>>>()?;
    let mut fields = Vec::new();
    fields.push(data("manifest_sha256", &manifest_sha256));
    fields.push(data(
        "platform",
        platform::name(platform).ok_or(status::MALFORMED)?,
    ));
    fields.push(data("release_id", &release_id));
    if let Some(miner) = &vlek_miner_release {
        fields.push(data("vlek_miner_release", miner));
    }
    out.event(ADMITTED, &[addr(input.destination)], &fields);
    let raw =
        tee_market_api::codec::body_bytes(input.message.body()).map_err(|_| status::MALFORMED)?;
    out.numbered(
        "tee.daughter_release.body",
        addr(input.destination),
        "data",
        raw,
        &[],
        1,
    )?;
    s.daughters.releases.push(DaughterRelease {
        release_id,
        platform,
        manifest_sha256,
        binding: sandbox_records::crypto::sha256(&manifest.service_binding.to_canonical()),
        vlek_miner_release,
        retire_at: None,
        notified: 0,
        profiles,
        orders: Vec::new(),
    });
    s.daughters_changed = true;
    Ok(())
}

fn retire_body(release_id: &Hash, retire_at: u64) -> Vec<u8> {
    let mut o = b"{\"release_id\":".to_vec();
    json::write_hex(release_id, &mut o);
    o.extend_from_slice(b",\"retire_at\":");
    json::write_num(retire_at, &mut o);
    o.push(b'}');
    k1::abi_bytes(&o)
}

/// `code_store.retire_daughter{release_id,retire_at}`; an empty body from
/// the store itself or the multisig continues the fan-out.
pub fn retire(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let me = addr(input.destination);
    let body =
        tee_market_api::codec::body_bytes(input.message.body()).map_err(|_| status::MALFORMED)?;
    if body.is_empty() {
        if sender != me && sender != common::dapp_root(input) {
            return Err(status::UNAUTHORIZED);
        }
    } else {
        from_multisig(input)?;
        let v = object(input.message.body())?;
        let [id, at] = v
            .fields(["release_id", "retire_at"])
            .ok_or(status::MALFORMED)?;
        let release_id: Hash = hex(id)?;
        let retire_at = num(at)?;
        let i = release_index(s, &release_id)?;
        let now = u64::from(input.context.block_time);
        let d = &mut s.daughters.releases[i];
        if d.retire_at.is_some_and(|t| t <= now) {
            return Err(status::MALFORMED);
        }
        d.retire_at = Some(retire_at);
        d.notified = 0;
        s.daughters_changed = true;
        out.event(
            RETIRING,
            &[me],
            &[
                data("release_id", &release_id),
                ("retire_at", EventValue::U64(retire_at)),
            ],
        );
    }
    let mut sent = 0;
    for d in &mut s.daughters.releases {
        let Some(at) = d.retire_at else { continue };
        while (d.notified as usize) < d.orders.len() && sent < ADMIT_BATCH {
            let to = tee_market_api::Address(d.orders[d.notified as usize].order_contract);
            out.send_with_callback(
                to,
                crate::ORDER_RETIRE_DAUGHTER,
                Vec::new(),
                retire_body(&d.release_id, at),
                tee_market_api::CODE_STORE_ORDER_ADMIN_FUEL,
            );
            d.notified += 1;
            sent += 1;
            s.daughters_changed = true;
        }
    }
    let rest = s
        .daughters
        .releases
        .iter()
        .any(|d| d.retire_at.is_some() && (d.notified as usize) < d.orders.len());
    if rest {
        out.send_with_fuel(
            me,
            crate::CODE_STORE_RETIRE_DAUGHTER,
            Vec::new(),
            k1::abi_bytes(&[]),
            FUEL,
        );
    }
    Ok(())
}

/// The profile's provider identifier is carried to R7 as `provider_name`.
/// R7 independently requires the same name and profile digest in the current
/// GOSH-published hosting list, so an absent or stale provider entry is refused.
fn provider_name(row: &ProfileRow) -> &[u8] {
    &row.provider_id
}

/// `code_store.allow_daughter_order{release_id,operator,service_binding_sha256,
/// hosting_profile_sha256,module_release_id,module_generation}` (Extensions X3).
pub fn allow(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    from_multisig(input)?;
    let v = object(input.message.body())?;
    let [id, op, b, p, m, g] = v
        .fields([
            "release_id",
            "operator",
            "service_binding_sha256",
            "hosting_profile_sha256",
            "module_release_id",
            "module_generation",
        ])
        .ok_or(status::MALFORMED)?;
    let release_id: Hash = hex(id)?;
    let operator: Hash = hex(op)?;
    let binding: Hash = hex(b)?;
    let profile: Hash = hex(p)?;
    let pair: (Hash, u64) = (hex(m)?, num(g)?);
    let i = release_index(s, &release_id)?;
    let serving = s.serving.ok_or(status::NOT_READY)?;
    let order_contract = raw(k1::order_of(&s.init, &operator));
    let d = &mut s.daughters.releases[i];
    // C11.6: only the ServiceBinding frozen with the admitted release.
    if binding != d.binding {
        return Err(status::MALFORMED);
    }
    let row = d
        .profiles
        .iter()
        .find(|r| r.profile_sha256 == profile && r.route == ROUTE_MODULE)
        .ok_or(status::MALFORMED)?;
    let name = provider_name(row).to_vec();
    if pair != serving {
        return Err(status::NOT_READY);
    }
    // X27: the profile's adapter is one the serving module publication carries.
    let adapters = s
        .releases
        .last()
        .and_then(|raw| AddArgs::from_bytes(raw).ok())
        .ok_or(status::MALFORMED)?
        .adapter_digests;
    if !adapters.contains(&row.adapter_release_id) {
        return Err(status::NOT_READY);
    }
    let (module_release_id, generation) = pair;
    let key = |a: &&Association| a.order_contract == order_contract && a.profile_sha256 == profile;
    match d.orders.iter().find(key) {
        Some(a) if a.binding != binding => return Err(status::MALFORMED),
        Some(_) => {}
        None if d.retire_at.is_some() => return Err(status::CLOSED),
        None => {
            d.orders.push(Association {
                order_contract,
                profile_sha256: profile,
                binding,
            });
            s.daughters_changed = true;
        }
    }
    out.event(
        ALLOWED,
        &[addr(input.destination)],
        &[
            data("hosting_profile_sha256", &profile),
            ("module_generation", EventValue::U64(generation)),
            data("module_release_id", &module_release_id),
            data("operator", &operator),
            data("provider_name", &name),
            data("release_id", &release_id),
            data("service_binding_sha256", &binding),
        ],
    );
    let mut o = b"{\"hosting_profile_sha256\":".to_vec();
    json::write_hex(&profile, &mut o);
    o.extend_from_slice(b",\"module_generation\":");
    json::write_num(generation, &mut o);
    o.extend_from_slice(b",\"module_release_id\":");
    json::write_hex(&module_release_id, &mut o);
    o.extend_from_slice(b",\"provider_name\":");
    json::write_str(&name, &mut o);
    o.extend_from_slice(b",\"release_id\":");
    json::write_hex(&release_id, &mut o);
    o.extend_from_slice(b",\"service_binding_sha256\":");
    json::write_hex(&binding, &mut o);
    o.push(b'}');
    out.send_with_callback(
        tee_market_api::Address(order_contract),
        crate::ORDER_ADMIT_DAUGHTER,
        Vec::new(),
        k1::abi_bytes(&o),
        tee_market_api::CODE_STORE_ORDER_ADMIN_FUEL,
    );
    Ok(())
}

/// The delivery fields of `miner.order.daughter_delivered`.
struct Delivery {
    order: u64,
    wallet: [u8; 64],
    provider: u16,
    release_id: Hash,
    machine_id_sha256: Hash,
    image_id_sha256: Hash,
    delivery_answer_sha256: Hash,
    module_release_id: Hash,
    module_generation: u64,
    submitting_release_id: Hash,
    receipt_id: Option<Hash>,
    terminal_only: bool,
}

fn dec(name: &[u8], v: u64, o: &mut Vec<u8>) {
    o.extend_from_slice(name);
    o.push(b'"');
    json::write_num(v, o);
    o.push(b'"');
}

impl Delivery {
    /// SHA-256 of the canonical Sandbox JSON object of every field except
    /// `submitting_release_id`: keys in byte order, integers as decimal
    /// strings, digests and addresses as lowercase hex (Interfaces §§1-2).
    fn digest(&self) -> Hash {
        let mut o = b"{\"delivery_answer_sha256\":".to_vec();
        json::write_hex(&self.delivery_answer_sha256, &mut o);
        o.extend_from_slice(b",\"image_id_sha256\":");
        json::write_hex(&self.image_id_sha256, &mut o);
        o.extend_from_slice(b",\"machine_id_sha256\":");
        json::write_hex(&self.machine_id_sha256, &mut o);
        dec(b",\"module_generation\":", self.module_generation, &mut o);
        o.extend_from_slice(b",\"module_release_id\":");
        json::write_hex(&self.module_release_id, &mut o);
        dec(b",\"order\":", self.order, &mut o);
        dec(b",\"provider\":", u64::from(self.provider), &mut o);
        if let Some(id) = self.receipt_id {
            o.extend_from_slice(b",\"receipt_id\":");
            json::write_hex(&id, &mut o);
        }
        o.extend_from_slice(b",\"release_id\":");
        json::write_hex(&self.release_id, &mut o);
        o.extend_from_slice(b",\"wallet\":");
        json::write_hex(&self.wallet, &mut o);
        o.push(b'}');
        common::crypto::sha256(&o)
    }

    /// The R7 notification: the native JSON of the forwarded fields.
    fn body(&self) -> Vec<u8> {
        let mut o = b"{\"delivery_answer_sha256\":".to_vec();
        json::write_hex(&self.delivery_answer_sha256, &mut o);
        for (name, h) in [
            (&b",\"image_id_sha256\":"[..], &self.image_id_sha256),
            (b",\"machine_id_sha256\":", &self.machine_id_sha256),
        ] {
            o.extend_from_slice(name);
            json::write_hex(h, &mut o);
        }
        o.extend_from_slice(b",\"module_generation\":");
        json::write_num(self.module_generation, &mut o);
        o.extend_from_slice(b",\"module_release_id\":");
        json::write_hex(&self.module_release_id, &mut o);
        o.extend_from_slice(b",\"order\":");
        json::write_num(self.order, &mut o);
        o.extend_from_slice(b",\"provider\":");
        json::write_num(u64::from(self.provider), &mut o);
        if let Some(id) = self.receipt_id {
            o.extend_from_slice(b",\"receipt_id\":");
            json::write_hex(&id, &mut o);
        }
        o.extend_from_slice(b",\"release_id\":");
        json::write_hex(&self.release_id, &mut o);
        o.extend_from_slice(b",\"submitting_release_id\":");
        json::write_hex(&self.submitting_release_id, &mut o);
        if self.terminal_only {
            o.extend_from_slice(b",\"terminal_only\":true");
        }
        o.extend_from_slice(b",\"wallet\":");
        json::write_hex(&self.wallet, &mut o);
        o.push(b'}');
        k1::abi_bytes(&o)
    }
}

/// `miner.order.daughter_delivered` from the fixed Nitro verifier (V12):
/// a fresh certification, or with `relay:"record"` the repeat of a pending one.
pub fn delivered(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    let nitro = k1::verifier(&s.init, platform::NITRO).ok_or(status::MALFORMED)?;
    if internal_caller(input, status::UNAUTHORIZED)? != nitro {
        return Err(status::UNAUTHORIZED);
    }
    let (serving, generation) = s.serving.ok_or(status::NOT_READY)?;
    let v = object(input.message.body())?;
    const NAMES: [&str; 11] = [
        "order_contract",
        "order",
        "wallet",
        "provider",
        "release_id",
        "machine_id_sha256",
        "image_id_sha256",
        "delivery_answer_sha256",
        "module_release_id",
        "module_generation",
        "submitting_release_id",
    ];
    let mut names12 = [""; 12];
    names12[..11].copy_from_slice(&NAMES);
    let mut names13 = [""; 13];
    names13[..11].copy_from_slice(&NAMES);
    names13[11] = "receipt_id";
    names13[12] = "relay";
    let (f, record, receipt_id) = match field_count(&v) {
        11 => (v.fields(NAMES).ok_or(status::MALFORMED)?, false, None),
        12 => {
            names12[11] = "relay";
            if let Some(all) = v.fields(names12) {
                if all[11].str() != Some(b"record") {
                    return Err(status::MALFORMED);
                }
                (
                    all[..11].try_into().map_err(|_| status::MALFORMED)?,
                    true,
                    None,
                )
            } else {
                names12[11] = "receipt_id";
                let all = v.fields(names12).ok_or(status::MALFORMED)?;
                (
                    all[..11].try_into().map_err(|_| status::MALFORMED)?,
                    false,
                    Some(hex(all[11])?),
                )
            }
        }
        13 => {
            let all = v.fields(names13).ok_or(status::MALFORMED)?;
            if all[12].str() != Some(b"record") {
                return Err(status::MALFORMED);
            }
            (
                all[..11].try_into().map_err(|_| status::MALFORMED)?,
                true,
                Some(hex(all[11])?),
            )
        }
        _ => return Err(status::MALFORMED),
    };
    if receipt_id == Some([0; 32]) {
        return Err(status::MALFORMED);
    }
    let order_contract: [u8; 64] = hex(f[0])?;
    let mut d = Delivery {
        order: num(f[1])?,
        wallet: hex(f[2])?,
        provider: u16::try_from(num(f[3])?).map_err(|_| status::MALFORMED)?,
        release_id: hex(f[4])?,
        machine_id_sha256: hex(f[5])?,
        image_id_sha256: hex(f[6])?,
        delivery_answer_sha256: hex(f[7])?,
        module_release_id: hex(f[8])?,
        module_generation: num(f[9])?,
        submitting_release_id: hex(f[10])?,
        receipt_id,
        terminal_only: false,
    };
    let hot = s.hot_daughters.as_ref().ok_or(status::MALFORMED)?;
    let release = hot.release(&d.release_id)?;
    let digest = d.digest();
    let (index, pending) = hot
        .pending
        .find((order_contract, d.order, d.module_generation))?;
    if record {
        // The original certification, relayed by the current module release.
        match pending {
            Some(p) if p.digest == digest => {}
            // A V2 terminal ACK can itself need repair after the actual R7
            // callback removed the certification. This authenticated route
            // cannot create new delivery: MinerOrder enforces terminal_only.
            None if receipt_id.is_some() => d.terminal_only = true,
            _ => return Err(status::MALFORMED),
        }
        if d.submitting_release_id != serving {
            return Err(status::MALFORMED);
        }
    } else {
        if d.module_generation < generation {
            return Err(status::CLOSED);
        }
        if d.module_generation != generation
            || d.module_release_id != serving
            || d.submitting_release_id != serving
        {
            return Err(status::MALFORMED);
        }
        let now = u64::from(input.context.block_time);
        if release.retire_at.is_some_and(|t| now >= t) {
            return Err(status::CLOSED);
        }
        match pending {
            Some(p) if p.digest == digest => return Ok(()),
            Some(_) => return Err(status::MALFORMED),
            None => {}
        }
        s.pending_inserted = Some((
            index,
            Pending {
                order_contract,
                order: d.order,
                module_generation: d.module_generation,
                digest,
                answer: d.delivery_answer_sha256,
            },
        ));
        out.event(
            DELIVERED,
            &[addr(input.destination)],
            &[
                data("answer_sha256", &d.delivery_answer_sha256),
                data("image_id_sha256", &d.image_id_sha256),
                data("machine_id_sha256", &d.machine_id_sha256),
                ("module_generation", EventValue::U64(d.module_generation)),
                data("module_release_id", &d.module_release_id),
                ("order", EventValue::U64(d.order)),
                (
                    "order_contract",
                    EventValue::Address(common::avm(tee_market_api::Address(order_contract))),
                ),
                data("submitting_release_id", &d.submitting_release_id),
            ],
        );
    }
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(status::UNAUTHORIZED);
    };
    let to = tee_market_api::Address(order_contract);
    let handler = match message.callback_handler_method_id {
        Some(ticket)
            if common::daughter_ticket::decode(ticket)
                .is_some_and(|(_, method)| method == crate::ORDER_DAUGHTER_DELIVERED) =>
        {
            out.event(
                "tee.call.sent",
                &[addr(input.destination)],
                &[
                    data("answer_sha256", &d.delivery_answer_sha256),
                    ("method", EventValue::U64(crate::ORDER_DAUGHTER_DELIVERED)),
                    ("order", EventValue::U64(d.order)),
                    ("ticket", EventValue::U64(ticket)),
                    ("to", EventValue::Address(avm(to))),
                ],
            );
            ticket
        }
        // Pre-ticket Nitro sent the original fixed method selector.
        Some(crate::ORDER_DAUGHTER_DELIVERED) | None => crate::ORDER_DAUGHTER_DELIVERED,
        _ => return Err(status::UNAUTHORIZED),
    };
    // The Nitro caller funds this separate downstream message. The unused
    // reserve of the just-delivered input is credited only after execution.
    let terminal = if receipt_id.is_some() {
        tee_market_api::MODULE_TERMINAL_ROUTE
    } else {
        0
    };
    if common::amount_of(input.message.extra(), tee_market_api::SHELL_CURRENCY_ID)
        < tee_market_api::CODE_STORE_DAUGHTER_FORWARD_FUNDING
            .checked_add(terminal)
            .ok_or(status::FULL)?
    {
        return Err(status::NOT_COVERED);
    }
    out.send_with_handler(
        to,
        crate::ORDER_DAUGHTER_DELIVERED,
        if terminal == 0 {
            Vec::new()
        } else {
            common::shell(terminal)
        },
        d.body(),
        tee_market_api::VERIFIER_NOTIFY_FUEL,
        handler,
    );
    Ok(())
}

/// `miner.order.transfer{order,module_generation}` from an associated K1
/// order contract: the zero-principal R3 turnover decision.
pub fn turnover(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    let sender = raw(internal_caller(input, status::UNAUTHORIZED)?);
    let hot = s.hot_daughters.as_ref().ok_or(status::MALFORMED)?;
    if !hot.associated(&sender) {
        return Err(status::UNAUTHORIZED);
    }
    let (_, serving) = s.serving.ok_or(status::NOT_READY)?;
    let v = object(input.message.body())?;
    let [o, g] = v
        .fields(["order", "module_generation"])
        .ok_or(status::MALFORMED)?;
    let (order, generation) = (num(o)?, num(g)?);
    let pending = hot.pending.contains_order(sender, order)?;
    if generation >= serving || pending {
        return Err(status::NOT_READY);
    }
    if common::amount_of(input.message.extra(), tee_market_api::SHELL_CURRENCY_ID)
        < tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING
    {
        return Err(status::NOT_COVERED);
    }
    let mut body = b"{\"module_generation\":".to_vec();
    json::write_num(generation, &mut body);
    body.extend_from_slice(b",\"order\":");
    json::write_num(order, &mut body);
    body.push(b'}');
    let to = tee_market_api::Address(sender);
    out.event(
        REFUND_AUTHORIZED,
        &[addr(input.destination)],
        &[
            ("module_generation", EventValue::U64(generation)),
            ("order", EventValue::U64(order)),
            ("order_contract", EventValue::Address(avm(to))),
        ],
    );
    out.send_with_callback(
        to,
        crate::ORDER_TRANSFER,
        common::shell(tee_market_api::MINER_ORDER_REFUND_FUNDING),
        k1::abi_bytes(&body),
        tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUEL,
    );
    Ok(())
}

/// G11: the AVM callback of a message this store sent. A refusal emits
/// `tee.call.failed{to,method,status,cause_msg_hash}`; a successful R7 recording receipt
/// discards the matching pending certification.
type Receipt = ([u8; 64], u64, u64, Hash);

fn callback_receipt(input: &MessageInput<'_>, out: &mut Out) -> Result<Option<Receipt>> {
    let (CanonicalMessage::Internal(m), Caller::Internal(from)) = (input.message, input.caller)
    else {
        return Err(status::MALFORMED);
    };
    let h = m.callback.ok_or(status::MALFORMED)?;
    if h.cause_address != input.destination {
        return Err(status::UNAUTHORIZED);
    }
    let (ticket, method) = match common::daughter_ticket::decode(m.method_id) {
        Some((_, crate::ORDER_DAUGHTER_DELIVERED)) => {
            (m.method_id, crate::ORDER_DAUGHTER_DELIVERED)
        }
        Some(_) => return Err(status::UNAUTHORIZED),
        None if matches!(
            m.method_id,
            crate::ORDER_DAUGHTER_DELIVERED
                | crate::ORDER_TRANSFER
                | crate::ORDER_ADMIT_DAUGHTER
                | crate::ORDER_RETIRE_DAUGHTER
        ) =>
        {
            (0, m.method_id)
        }
        None => return Err(status::MALFORMED),
    };
    if ticket != 0 && from.dapp_id != input.destination.dapp_id {
        return Err(status::UNAUTHORIZED);
    }
    if h.status_code != 0 {
        out.event(
            CALL_FAILED,
            &[addr(input.destination)],
            &[
                (
                    "cause_msg_hash",
                    EventValue::Data(h.cause_msg_hash.to_vec()),
                ),
                ("method", EventValue::U64(method)),
                ("status", EventValue::U64(h.status_code.into())),
                ("ticket", EventValue::U64(ticket)),
                ("to", EventValue::Address(from)),
            ],
        );
        return Ok(None);
    }
    if method != crate::ORDER_DAUGHTER_DELIVERED {
        return Ok(None);
    }
    let v = object(m.body)?;
    let [o, g, a] = v
        .fields(["order", "module_generation", "delivery_answer_sha256"])
        .ok_or(status::MALFORMED)?;
    let (order, generation, answer): (u64, u64, Hash) = (num(o)?, num(g)?, hex(a)?);
    Ok(Some((raw(addr(from)), order, generation, answer)))
}

/// Already-in-flight legacy callbacks retain their original semantics until
/// the administrator has explicitly activated the indexed format.
pub fn callback(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    if let Some((source, order, generation, answer)) = callback_receipt(input, out)? {
        if let Some(p) = s
            .daughters
            .pending
            .iter()
            .position(|p| p.key() == (source, order, generation) && p.answer == answer)
        {
            s.daughters.pending.remove(p);
            s.daughters_changed = true;
        }
    }
    Ok(())
}

/// The state was validated on every ordinary write; receipt deletion preserves
/// canonical ordering. Only inspect the fixed footer and logarithmically many
/// fixed-size records. Never decode or copy unrelated saved data in patch mode.
pub(crate) fn callback_indexed(input: &MessageInput<'_>, minimum: usize) -> Result<MessageOutput> {
    let raw = input.state;
    let (start, count) = pending_bounds(raw, minimum).ok_or(status::MALFORMED)?;
    let mut out = Out::new();
    let mut remove = None;
    if let Some((source, order, generation, answer)) = callback_receipt(input, &mut out)? {
        let key = (source, order, generation);
        let mut lo = 0;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = start + mid * PENDING_BYTES;
            let pending = Pending::decode(&mut Reader::new(&raw[at..at + PENDING_BYTES]))
                .map_err(|_| status::MALFORMED)?;
            match pending.key().cmp(&key) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
                core::cmp::Ordering::Equal => {
                    if pending.answer == answer {
                        remove = Some(at);
                    }
                    break;
                }
            }
        }
    }
    let update = match input.required_state_output_mode {
        StateOutputMode::DataPatchList => {
            let mut patch = common::patch::Builder::new();
            if let Some(at) = remove {
                patch.replace(at, PENDING_BYTES, &[]);
                patch.replace(raw.len() - 4, 4, &((count - 1) as u32).to_le_bytes());
            }
            StateUpdate::DataPatchList(patch.finish(raw).ok_or(status::FULL)?)
        }
        StateOutputMode::FullReplace => {
            // The runtime only requests full replacement for at most 65,536
            // bytes; retain its exact state encoding and receipt semantics.
            if raw.len() > 65_536 {
                return Err(status::MALFORMED);
            }
            let next = if let Some(at) = remove {
                // Copy each surviving byte once. Cloning and then draining a
                // middle record shifts the tail again and can outrun the
                // fixed callback budget even in the host's small-state mode.
                let mut next = Vec::with_capacity(raw.len() - PENDING_BYTES);
                next.extend_from_slice(&raw[..at]);
                next.extend_from_slice(&raw[at + PENDING_BYTES..raw.len() - 4]);
                next.extend_from_slice(&((count - 1) as u32).to_le_bytes());
                next
            } else {
                raw.to_vec()
            };
            StateUpdate::FullReplace(next)
        }
    };
    Ok(out.finish_update(update))
}
