//! Initial daughter Boot authority from the measured network's original native
//! inputs (GOSH Sandbox §§2–4, X14, S7).

use crate::{
    chain::Events,
    image::{self, Host, Machine},
    release::{self, Loaded},
};
use sandbox_client::lifecycle::{observe_lease, Lifecycle};
use sandbox_records::{
    canon::Origin, crypto::sha256, sbc3, Artifacts, BootKey, DaughterManifest, NetworkRelease,
    Placement, Profile, Record, Route, LAUNCH_UKI, PLATFORM_SNP,
};
use std::{
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use tee_miner_verifier::Collateral;
use tee_seller::daughter_chain::{
    daughter_openings, daughter_order_identity, paid_daughter_order, pinned_code_store,
};

/// The facts and artifacts from which the measured supervisor constructs Boot.
pub struct Inputs {
    pub release: NetworkRelease,
    pub manifest: DaughterManifest,
    pub host: Host,
    pub artifacts: Artifacts,
}

/// The supervisor's X14/S7 startup. A module locator selects native discovery
/// before any of the three named representations can be read.
pub async fn initialize(
    events: &impl Events,
    authority: (&[u8; 32], &sbc3::Vector),
    runtime: &Path,
    config: &Path,
    observed: &Machine,
    loaded: &Loaded<'_>,
    collateral: impl AsyncFnOnce() -> Result<Collateral, String>,
) -> Result<Inputs, String> {
    let boot_input = runtime.join("boot-input.json");
    let manifest = config.join("daughter-manifest.json");
    let release = config.join("network-release.json");
    let inputs = if runtime
        .join(image::R2_LOCATOR)
        .try_exists()
        .map_err(|_| "cannot locate the original R2 locator")?
    {
        let inputs =
            resolve_module(events, authority, runtime, observed, loaded, collateral).await?;
        store(&boot_input, &inputs.host.to_canonical())?;
        inputs
    } else {
        let bytes = fs::read(&boot_input)
            .map_err(|_| "missing original R2 locator or direct VLEK inputs")?;
        let host = Host::parse(&bytes)?;
        if !matches!(host.placement, Placement::Vlek { .. }) {
            return Err("missing original R2 locator".into());
        }
        let bytes =
            fs::read(&manifest).map_err(|_| "cannot read the direct VLEK release locator")?;
        let id = DaughterManifest::from_canonical(&bytes)
            .map_err(|_| "invalid daughter release locator")?
            .release_id;
        resolve_vlek(events, authority, &id, host, observed, loaded).await?
    };
    store(&release, &inputs.release.to_canonical())?;
    store(&manifest, &inputs.manifest.to_canonical())?;
    Ok(inputs)
}

fn store(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|_| format!("cannot write the verified opening at {}", path.display()))
}

/// X14: resolve the original paid R2 before Boot. The selector consists of the
/// module operator account id and the big-endian R2 order number. The proved K1
/// emitter authenticates the operator corresponding to that address.
async fn resolve_module(
    events: &impl Events,
    authority: (&[u8; 32], &sbc3::Vector),
    runtime: &Path,
    observed: &Machine,
    loaded: &Loaded<'_>,
    collateral: impl AsyncFnOnce() -> Result<Collateral, String>,
) -> Result<Inputs, String> {
    let selector: [u8; 40] = fs::read(runtime.join(image::R2_LOCATOR))
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                "missing original R2 locator"
            } else {
                "cannot read the original R2 locator"
            }
        })?
        .try_into()
        .map_err(|_| "invalid original R2 locator length")?;
    let operator: [u8; 32] = selector[..32].try_into().expect("32-byte operator id");
    let number = u64::from_be_bytes(selector[32..].try_into().expect("8-byte order number"));
    let (network, vector) = authority;
    let account = sbc3::operator_order(network, vector, &operator)
        .map_err(|_| "invalid measured K1 vector")?;
    let now = events.newest_block_time().await?;
    // Both R2 event intents, with the original input of each, are in this account's view.
    let orders = events.events(&account, None).await?;
    let mut matching = orders.iter().filter_map(|(event, input)| {
        let (order, release) = daughter_order_identity(event, &account)?;
        (order == number).then_some((event, input, release))
    });
    let (event, input, release_id) = matching
        .next()
        .ok_or("no original R2 matches the locator")?;
    if matching.next().is_some() {
        return Err("multiple original R2 events match the selector".into());
    }

    let (manifest, release) = read_release(events, authority, &release_id, now).await?;
    let (order, seller) = paid_daughter_order(&account, &orders, &release, event, input)
        .ok_or("invalid original paid R2")?;
    let lease_events = events.events(&order.lease, None).await?;
    let (lease, Lifecycle::Pending) = observe_lease(&release, &order.lease, &lease_events)
        .map_err(|_| "invalid original Sandbox order")?
        .ok_or("no original funded Sandbox order")?
    else {
        return Err("the original Sandbox order is no longer pending".into());
    };
    if lease.terms.customer_pubkey != order.lease_owner
        || lease.nonce != order.lease_nonce
        || lease.init_hash != order.lease_init_hash
        || lease.terms.seller_wallet != seller
    {
        return Err("the original Sandbox order differs from R2".into());
    }
    let hosting = manifest
        .hosting_profile(&order.hosting_profile_sha256)
        .ok_or("R2 hosting profile is absent from the K3 opening")?;
    if hosting.route != Route::Module
        || hosting.provider_id != order.provider_name
        || hosting.platform != PLATFORM_SNP
        || hosting.launch != LAUNCH_UKI
    {
        return Err("the K3 hosting profile differs from R2".into());
    }
    let placement = Placement::Module {
        module_operator: operator,
        order: order.order,
        ordering_wallet: order.ordering_wallet,
        provider: order.provider,
        hosting_profile_sha256: order.hosting_profile_sha256,
    };
    let profile = lease.terms.profile;
    let artifacts = checked_artifacts(&manifest, &release, &profile, observed, loaded)?;

    // These are openings of the actual allocation. Only the matching native order
    // above sets placement and Profile. Before TDA2 the module compares the opened
    // identity and endpoint to its own console and verifies the quote and collateral.
    let ip = fs::read_to_string(runtime.join(image::PUBLIC_IP))
        .map_err(|_| "missing NoCloud public endpoint observation")?;
    let ip: Ipv4Addr = ip
        .parse()
        .map_err(|_| "invalid NoCloud public endpoint observation")?;
    let identity = fs::read_to_string(runtime.join(image::MACHINE_ID))
        .map_err(|_| "missing VPSBG console server number opening")?;
    if identity
        .parse::<u64>()
        .ok()
        .is_none_or(|id| id == 0 || id.to_string() != identity)
    {
        return Err("invalid VPSBG console server number opening".into());
    }
    let collateral = collateral().await?;
    if !matches!(collateral, Collateral::Snp(_)) {
        return Err("the SNP boot requires a typed SNP collateral opening".into());
    }
    let host = Host {
        placement,
        endpoint: Origin(ip.into()),
        key: BootKey::MachineIdSha256(sha256(identity.as_bytes())),
        profile,
        collateral: vec![serde_json::to_vec(&collateral)
            .map_err(|_| "cannot encode the SNP collateral opening")?],
    };
    Ok(Inputs {
        release,
        manifest,
        host,
        artifacts,
    })
}

/// X14: a direct daughter opens its admitted SNP release without a module R2.
async fn resolve_vlek(
    events: &impl Events,
    authority: (&[u8; 32], &sbc3::Vector),
    release_id: &[u8; 32],
    host: Host,
    observed: &Machine,
    loaded: &Loaded<'_>,
) -> Result<Inputs, String> {
    let (
        Placement::Vlek {
            csp_id,
            hosting_profile_sha256,
            ..
        },
        BootKey::AssignmentPubkey(_),
    ) = (&host.placement, &host.key)
    else {
        return Err("invalid VLEK boot input".into());
    };
    let now = events.newest_block_time().await?;
    let (manifest, release) = read_release(events, authority, release_id, now).await?;
    let hosting = manifest
        .hosting_profile(hosting_profile_sha256)
        .ok_or("VLEK hosting profile is absent from the K3 opening")?;
    if !matches!(&hosting.route, Route::DirectVlek { csp_id: admitted, .. } if admitted == csp_id) {
        return Err("VLEK hosting profile differs from the admitted route".into());
    }
    selected(manifest, release, host, observed, loaded)
}

async fn read_release(
    events: &impl Events,
    (network, vector): (&[u8; 32], &sbc3::Vector),
    release_id: &[u8; 32],
    now: u64,
) -> Result<(DaughterManifest, NetworkRelease), String> {
    let k3 = pinned_code_store(network, vector).ok_or("invalid measured K1 vector")?;
    let history = events.events(&k3, None).await?;
    daughter_openings(network, vector, release_id, &history, now)
        .ok_or_else(|| "invalid K3 release openings".into())
}

fn selected(
    manifest: DaughterManifest,
    release: NetworkRelease,
    host: Host,
    observed: &Machine,
    loaded: &Loaded<'_>,
) -> Result<Inputs, String> {
    if host.collateral.len() != 1 || host.collateral[0].is_empty() {
        return Err("the SNP boot requires one collateral opening".into());
    }
    let artifacts = checked_artifacts(&manifest, &release, &host.profile, observed, loaded)?;
    Ok(Inputs {
        release,
        manifest,
        host,
        artifacts,
    })
}

fn checked_artifacts(
    manifest: &DaughterManifest,
    release: &NetworkRelease,
    profile: &Profile,
    observed: &Machine,
    loaded: &Loaded<'_>,
) -> Result<Artifacts, String> {
    if manifest.platform() != PLATFORM_SNP
        || !observed.with_workspace(profile.disk_mib).covers(profile)
    {
        return Err("the measured SNP guest cannot run the selected profile".into());
    }
    Ok(release::select(manifest, release, profile, loaded)?)
}
