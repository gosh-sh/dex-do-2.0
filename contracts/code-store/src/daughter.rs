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

/// The daughter section that follows the retired releases. A state written
/// before it has none, which reads as empty.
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

impl Encode for Daughters {
    fn encode(&self, out: &mut Vec<u8>) {
        self.releases.encode(out);
        self.pending.encode(out);
    }
}

impl Decode for Daughters {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Daughters {
            releases: r.get()?,
            pending: r.get()?,
        })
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
        || release.market_package_vector[..] != s.init.ids.to_bytes()[..]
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
                FUEL,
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
    let mut o = b"{\"release_id\":".to_vec();
    json::write_hex(&release_id, &mut o);
    o.extend_from_slice(b",\"hosting_profile_sha256\":");
    json::write_hex(&profile, &mut o);
    o.extend_from_slice(b",\"provider_name\":");
    json::write_str(&name, &mut o);
    o.extend_from_slice(b",\"service_binding_sha256\":");
    json::write_hex(&binding, &mut o);
    o.extend_from_slice(b",\"module_release_id\":");
    json::write_hex(&module_release_id, &mut o);
    o.extend_from_slice(b",\"module_generation\":");
    json::write_num(generation, &mut o);
    o.push(b'}');
    out.send_with_callback(
        tee_market_api::Address(order_contract),
        crate::ORDER_ADMIT_DAUGHTER,
        Vec::new(),
        k1::abi_bytes(&o),
        FUEL,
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
        o.extend_from_slice(b",\"release_id\":");
        json::write_hex(&self.release_id, &mut o);
        o.extend_from_slice(b",\"wallet\":");
        json::write_hex(&self.wallet, &mut o);
        o.push(b'}');
        common::crypto::sha256(&o)
    }

    /// The R7 notification: the native JSON of the forwarded fields.
    fn body(&self) -> Vec<u8> {
        let mut o = b"{\"order\":".to_vec();
        json::write_num(self.order, &mut o);
        o.extend_from_slice(b",\"wallet\":");
        json::write_hex(&self.wallet, &mut o);
        o.extend_from_slice(b",\"provider\":");
        json::write_num(u64::from(self.provider), &mut o);
        for (name, h) in [
            (&b",\"release_id\":"[..], &self.release_id),
            (b",\"machine_id_sha256\":", &self.machine_id_sha256),
            (b",\"image_id_sha256\":", &self.image_id_sha256),
            (
                b",\"delivery_answer_sha256\":",
                &self.delivery_answer_sha256,
            ),
            (b",\"module_release_id\":", &self.module_release_id),
        ] {
            o.extend_from_slice(name);
            json::write_hex(h, &mut o);
        }
        o.extend_from_slice(b",\"module_generation\":");
        json::write_num(self.module_generation, &mut o);
        o.extend_from_slice(b",\"submitting_release_id\":");
        json::write_hex(&self.submitting_release_id, &mut o);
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
    let (f, record) = if field_count(&v) == 12 {
        let mut names = [""; 12];
        names[..11].copy_from_slice(&NAMES);
        names[11] = "relay";
        let all = v.fields(names).ok_or(status::MALFORMED)?;
        if all[11].str() != Some(b"record") {
            return Err(status::MALFORMED);
        }
        let mut f = [all[0]; 11];
        f.copy_from_slice(&all[..11]);
        (f, true)
    } else {
        (v.fields(NAMES).ok_or(status::MALFORMED)?, false)
    };
    let order_contract: [u8; 64] = hex(f[0])?;
    let d = Delivery {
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
    };
    let i = release_index(s, &d.release_id)?;
    let digest = d.digest();
    let key = |p: &Pending| {
        p.order_contract == order_contract
            && p.order == d.order
            && p.module_generation == d.module_generation
    };
    let pending = s.daughters.pending.iter().position(key);
    if record {
        // The original certification, relayed by the current module release.
        match pending {
            Some(p) if s.daughters.pending[p].digest == digest => {}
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
        if s.daughters.releases[i].retire_at.is_some_and(|t| now >= t) {
            return Err(status::CLOSED);
        }
        match pending {
            Some(p) if s.daughters.pending[p].digest == digest => return Ok(()),
            Some(_) => return Err(status::MALFORMED),
            None => {}
        }
        s.daughters.pending.push(Pending {
            order_contract,
            order: d.order,
            module_generation: d.module_generation,
            digest,
            answer: d.delivery_answer_sha256,
        });
        s.daughters_changed = true;
        out.event(
            DELIVERED,
            &[addr(input.destination)],
            &[data("answer_sha256", &d.delivery_answer_sha256)],
        );
    }
    out.send_with_callback(
        tee_market_api::Address(order_contract),
        crate::ORDER_DAUGHTER_DELIVERED,
        Vec::new(),
        d.body(),
        FUEL,
    );
    Ok(())
}

/// `miner.order.transfer{order,module_generation}` from an associated K1
/// order contract: the zero-principal R3 turnover decision.
pub fn turnover(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    let sender = raw(internal_caller(input, status::UNAUTHORIZED)?);
    if !s
        .daughters
        .releases
        .iter()
        .any(|d| d.orders.iter().any(|a| a.order_contract == sender))
    {
        return Err(status::UNAUTHORIZED);
    }
    let (_, serving) = s.serving.ok_or(status::NOT_READY)?;
    let v = object(input.message.body())?;
    let [o, g] = v
        .fields(["order", "module_generation"])
        .ok_or(status::MALFORMED)?;
    let (order, generation) = (num(o)?, num(g)?);
    let pending = s
        .daughters
        .pending
        .iter()
        .any(|p| p.order_contract == sender && p.order == order);
    if generation >= serving || pending {
        return Err(status::NOT_READY);
    }
    let mut body = b"{\"order\":".to_vec();
    json::write_num(order, &mut body);
    body.extend_from_slice(b",\"module_generation\":");
    json::write_num(generation, &mut body);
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
        Vec::new(),
        k1::abi_bytes(&body),
        FUEL,
    );
    Ok(())
}

/// G11: the AVM callback of a message this store sent. A refusal emits
/// `tee.call.failed{to,method,status,cause_msg_hash}`; a successful R7 recording receipt
/// discards the matching pending certification.
pub fn callback(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    let (CanonicalMessage::Internal(m), Caller::Internal(from)) = (input.message, input.caller)
    else {
        return Err(status::MALFORMED);
    };
    let h = m.callback.ok_or(status::MALFORMED)?;
    if h.cause_address != input.destination {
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
                ("method", EventValue::U64(m.method_id)),
                ("status", EventValue::U64(h.status_code.into())),
                ("to", EventValue::Address(from)),
            ],
        );
        return Ok(());
    }
    if m.method_id != crate::ORDER_DAUGHTER_DELIVERED {
        return Ok(());
    }
    let v = object(m.body)?;
    let [o, g, a] = v
        .fields(["order", "module_generation", "delivery_answer_sha256"])
        .ok_or(status::MALFORMED)?;
    let (order, generation, answer): (u64, u64, Hash) = (num(o)?, num(g)?, hex(a)?);
    let source = raw(addr(from));
    if let Some(p) = s.daughters.pending.iter().position(|p| {
        p.order_contract == source
            && p.order == order
            && p.module_generation == generation
            && p.answer == answer
    }) {
        s.daughters.pending.remove(p);
        s.daughters_changed = true;
    }
    Ok(())
}
