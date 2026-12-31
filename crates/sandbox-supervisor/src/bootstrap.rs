//! Initial daughter Boot authority from the measured network's original native
//! inputs (GOSH Sandbox §§2–4, X14, S7).

use crate::{
    chain::{module_key, Events},
    image::{self, Host, Machine},
    release::{self, Loaded},
};
use sandbox_client::lifecycle::{observe_lease, Lifecycle};
use sandbox_records::{
    canon::Origin, crypto::sha256, sbc3, Artifacts, BootKey, DaughterManifest, NetworkRelease,
    Placement, Profile, Record, Route, A64, LAUNCH_UKI, PLATFORM_SNP,
};
use std::{
    fs,
    future::Future,
    io::{self, Write},
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use tee_miner::Attestor;
use tee_miner_verifier::{Collateral, EvidenceEnvelope};
use tee_seller::{
    avm_events::Event,
    daughter_chain::{
        admission, csp_entry, daughter_openings, daughter_order_identity, ordering_signer,
        paid_daughter_order, pinned_code_store,
    },
    sandbox::VerifiedOrder,
};
use tee_seller_client::{Failure, Pause, Vendor};
use tokio::time::Instant;

/// The facts and artifacts from which the measured supervisor constructs Boot.
pub struct Inputs {
    pub release: NetworkRelease,
    pub manifest: DaughterManifest,
    pub host: Host,
    pub artifacts: Artifacts,
    /// Interfaces §4: the keys of the parent and, on the module route, of the customer, and there
    /// the operator and the key of the module.
    pub known: Vec<[u8; 32]>,
    pub module: Option<([u8; 32], [u8; 32])>,
}

/// M 3.1, 5.8: a chain read. One that fails says nothing about the rental, so it is repeated after
/// the seller program's pauses.
async fn answered<T, F: Future<Output = Result<T, String>>>(read: impl Fn() -> F) -> T {
    let (since, mut pause) = (Instant::now(), Pause::default());
    loop {
        match read().await {
            Ok(answer) => return answer,
            Err(error) => eprintln!(
                "sandbox-supervisor: a chain read failed, waited {} s: {error}",
                since.elapsed().as_secs()
            ),
        }
        pause.next().await;
    }
}

async fn newest_block_time(events: &impl Events) -> u64 {
    answered(|| events.newest_block_time()).await
}

/// M 3.1: what `find` decides from the events of `account`. A Block Manager can be behind the
/// chain, so a fact that its answer does not have yet, `None`, is not known: only the events after
/// the last read are asked for, after the seller program's pauses.
async fn found<T>(
    events: &impl Events,
    account: &A64,
    what: &str,
    find: impl Fn(&[Event]) -> Option<Result<T, String>>,
) -> Result<T, String> {
    let (since, mut pause) = (Instant::now(), Pause::default());
    let (mut rows, mut after) = (Vec::new(), None);
    loop {
        let read = answered(|| events.events(account, None, after.clone())).await;
        rows.extend(read.0);
        after = read.1;
        if let Some(answer) = find(&rows) {
            return answer;
        }
        eprintln!(
            "sandbox-supervisor: {what} is not visible yet, waited {} s",
            since.elapsed().as_secs()
        );
        pause.next().await;
    }
}

/// The original funded order at `lease`, which still waits for its delivery.
async fn pending_order(
    events: &impl Events,
    release: &NetworkRelease,
    lease: &A64,
) -> Result<VerifiedOrder, String> {
    let mut rows = found(events, lease, "the original funded Sandbox order", |rows| {
        rows.iter()
            .any(|e| tee_seller::sandbox::funded_address(e).as_ref() == Some(lease))
            .then(|| Ok(rows.to_vec()))
    })
    .await?;
    let payer = rows
        .iter()
        .find_map(tee_seller::sandbox::funding_payer)
        .ok_or("invalid principal funding")?;
    let proof = found(events, &payer, "customer Wallet identity", |events| {
        events
            .iter()
            .find(|e| tee_seller::daughter_chain::authority_event(release, &payer, e).is_some())
            .cloned()
            .map(Ok)
    })
    .await?;
    rows.push(proof);
    match observe_lease(release, lease, &rows) {
        Err(_) => Err("invalid original Sandbox order".into()),
        Ok(None) => Err("missing order".into()),
        Ok(Some((order, Lifecycle::Pending))) => Ok(order),
        Ok(Some(_)) => Err("the original Sandbox order is no longer pending".into()),
    }
}

/// The supervisor's X14/S7 startup. A module locator selects native discovery
/// before any of the three named representations can be read.
pub async fn initialize<C: Future<Output = Result<Collateral, Failure>>>(
    events: &impl Events,
    authority: (&[u8; 32], &sbc3::Vector),
    runtime: &Path,
    config: &Path,
    observed: &Machine,
    loaded: &Loaded<'_>,
    collateral: impl Fn() -> C,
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
/// module operator account id and the big-endian R2 order number. The K1
/// emitter authenticates the operator corresponding to that address.
async fn resolve_module<C: Future<Output = Result<Collateral, Failure>>>(
    events: &impl Events,
    authority: (&[u8; 32], &sbc3::Vector),
    runtime: &Path,
    observed: &Machine,
    loaded: &Loaded<'_>,
    collateral: impl Fn() -> C,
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
    // All R2 events are in this account's view.
    let what = "the original R2 of the locator";
    let (orders, at, release_id) = found(events, &account, what, |rows| {
        let mut matching = rows.iter().enumerate().filter_map(|(at, event)| {
            let (order, release) = daughter_order_identity(event, &account)?;
            (order == number).then_some((at, release))
        });
        let (at, release) = matching.next()?;
        Some(if matching.next().is_some() {
            Err("multiple original R2 events match the selector".into())
        } else {
            Ok((rows.to_vec(), at, release))
        })
    })
    .await?;
    let event = &orders[at];

    let (manifest, release, ..) = read_release(events, authority, &release_id).await?;
    let (order, seller) = paid_daughter_order(&account, &orders, &release, event)
        .ok_or("invalid original paid R2")?;
    let lease = pending_order(events, &release, &order.lease).await?;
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
    let parent = ordering_signer(event, &account).ok_or("invalid original paid R2")?;
    let mut pause = Pause::default();
    let module = loop {
        if let Some(module) = answered(|| module_key(events, &release, &operator)).await {
            break module;
        }
        eprintln!("sandbox-supervisor: the module of the original R2 is not visible yet");
        pause.next().await;
        // The machine asks again only while the rental can still be delivered.
        pending_order(events, &release, &order.lease).await?;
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
    let port = fs::read_to_string(runtime.join(image::PORT))
        .map_err(|_| "missing NoCloud port observation")?;
    let port = port
        .parse()
        .map_err(|_| "invalid NoCloud port observation")?;
    let identity = fs::read_to_string(runtime.join(image::MACHINE_ID))
        .map_err(|_| "missing VPSBG console server number opening")?;
    if identity
        .parse::<u64>()
        .ok()
        .is_none_or(|id| id == 0 || id.to_string() != identity)
    {
        return Err("invalid VPSBG console server number opening".into());
    }
    // T §22.4: keep late answers eligible. Each read that still shows a pending
    // rental lets the machine ask again alongside any unanswered requests.
    use futures_util::{stream::FuturesUnordered, StreamExt};
    let mut open = FuturesUnordered::new();
    let mut pause = Pause::default();
    let collateral = 'lookup: loop {
        open.push(collateral());
        let check = async {
            pause.next().await;
            pending_order(events, &release, &order.lease).await
        };
        tokio::pin!(check);
        loop {
            tokio::select! {
                Some(answer) = open.next() => match answer {
                    Ok(value) => break 'lookup value,
                    Err(Failure::Final(error)) => return Err(error),
                    Err(Failure::Transient(error)) => {
                        eprintln!("sandbox-supervisor: no SNP collateral: {error}");
                    }
                },
                pending = &mut check => {
                    pending?;
                    break;
                }
            }
        }
    };
    drop(open);
    let host = Host {
        placement,
        endpoint: Origin(ip.into(), port),
        key: BootKey::MachineIdSha256(sha256(identity.as_bytes())),
        parent_pubkey: None,
        profile,
        collateral: snp_input(&collateral)?,
    };
    Ok(Inputs {
        release,
        manifest,
        host,
        artifacts,
        known: vec![lease.terms.access_key, parent],
        module: Some((operator, module)),
    })
}

/// The verification input of an SNP daughter's openings (V10).
pub fn snp_input(collateral: &Collateral) -> Result<Vec<Vec<u8>>, String> {
    if !matches!(collateral, Collateral::Snp(_)) {
        return Err("the SNP boot requires a typed SNP collateral opening".into());
    }
    let bytes =
        serde_json::to_vec(collateral).map_err(|_| "cannot encode the SNP collateral opening")?;
    Ok(vec![bytes])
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
    let (manifest, release, history, now) = read_release(events, authority, release_id).await?;
    let hosting = manifest
        .hosting_profile(hosting_profile_sha256)
        .ok_or("VLEK hosting profile is absent from the K3 opening")?;
    let miner = match &hosting.route {
        Route::DirectVlek {
            csp_id: admitted,
            vlek_miner_release,
        } if admitted == csp_id => vlek_miner_release,
        _ => return Err("VLEK hosting profile differs from the admitted route".into()),
    };
    // Security Protocol S2: the designated miner release admits this cloud and is not retired.
    let (network, vector) = authority;
    let k3 = pinned_code_store(network, vector).ok_or("invalid measured K1 vector")?;
    let csp_ids = csp_entry(&k3, miner, &history, now, &mut Vec::new());
    if !csp_ids.is_some_and(|ids| ids.iter().any(|id| id.as_bytes() == csp_id)) {
        return Err("the designated miner release is not admitted on this cloud".into());
    }
    selected(manifest, release, host, observed, loaded)
}

async fn read_release(
    events: &impl Events,
    (network, vector): (&[u8; 32], &sbc3::Vector),
    release_id: &[u8; 32],
) -> Result<(DaughterManifest, NetworkRelease, Vec<Event>, u64), String> {
    let k3 = pinned_code_store(network, vector).ok_or("invalid measured K1 vector")?;
    let now = newest_block_time(events).await;
    found(events, &k3, "the K3 admission of the release", |rows| {
        admission(&k3, release_id, rows)?;
        let openings = daughter_openings(network, vector, release_id, rows, now);
        let openings = openings.map(|(manifest, release)| (manifest, release, rows.to_vec(), now));
        Some(openings.ok_or_else(|| "invalid K3 release openings".into()))
    })
    .await
}

/// The public chip collateral of this guest's report, which selects it at the existing fixed AMD
/// KDS origin. Boot still answers the appraiser's fresh challenge over the exact Boot record and
/// the TLS key generated for it. A report that the host does not give now is asked for again.
pub async fn snp_collateral(
    attestor: &dyn Attestor,
    vendor: &dyn Vendor,
) -> Result<Collateral, Failure> {
    let attestation = attestor.attest([0; 64]).await;
    vendor
        .collateral(&EvidenceEnvelope {
            v: 1,
            nonce: [0; 32],
            key_manifest: Vec::new(),
            attestation: attestation.map_err(Failure::Transient)?,
        })
        .await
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
    let known = host.parent_pubkey.into_iter().collect();
    Ok(Inputs {
        release,
        manifest,
        host,
        artifacts,
        known,
        module: None,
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
        return Err(format!(
            "the measured SNP guest cannot run the selected profile: it has {} vCPU and {} MiB of \
             free memory, the profile takes {} vCPU, {} MiB of RAM and {} MiB of workspace",
            observed.vcpu, observed.memory_mib, profile.vcpu, profile.ram_mib, profile.disk_mib
        ));
    }
    Ok(release::select(manifest, release, profile, loaded)?)
}
