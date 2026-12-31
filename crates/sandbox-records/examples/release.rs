//! Writes the two canonical records of a GOSH Sandbox release (Interfaces §3) from the files of
//! finished builds:
//!
//! ```sh
//! cargo run --example release -- network NETWORK_JSON ORDER_CODE SERVICE_CODE OUTPUT [PUBLISHED [ARTIFACTS]]
//! cargo run --example release -- manifest INPUTS_JSON OUTPUT_DIR
//! ```
//!
//! `network` writes `network-release.json` of the market of `NETWORK_JSON`, the `network.json` of
//! the images. `ORDER_CODE` and `SERVICE_CODE` are the `target/avm` directories of the release
//! builds of `contracts/sandbox-order` and `contracts/sandbox-service`. With `PUBLISHED`, the
//! network's list of published contracts, code that is not the published code is refused.
//!
//! `manifest` writes into the new directory `OUTPUT_DIR` the `daughter-manifest.json` of one
//! finished daughter image and `admission.json`, the facts that `contracts/sandbox_shellnet.py`
//! sends. `INPUTS_JSON` holds (paths are relative to the current directory):
//!
//! - `network_release`: the `network-release.json` that the miner image also holds;
//! - `daughter`: the output directory of the daughter build (`deploy/uki/daughter.sh`);
//!   `test_build`, optional: `true` takes a test build, which is refused otherwise;
//! - `policy`: the output of `tests/hardware/policy/policy.py uki` for that image, whose rows of
//!   one firmware and vCPU count the manifest takes;
//! - `profiles`: the `{vcpu,ram_mib,disk_mib}` that the image is offered with;
//! - `snapshot_hash`: the hex of the admitted source snapshot; `build_inputs` and
//!   `build_evidence`: the files whose SHA-256 the manifest commits;
//! - `provider`, `adapter` and `api_manifest`: the hosting entry's name, the adapter artifact of
//!   the deployment module and the provider's API manifest. `code_store.add` of the module must
//!   carry the SHA-256 of the same `adapter`;
//! - `vlek_miner_release`, optional: the miner release whose CSP entry also covers the daughter.
use std::{fs, path::Path};

use sandbox_records::{
    crypto::{blake3, sha256},
    sbc3, Artifacts, DaughterManifest, HostingProfile, Launch, NetworkRelease, Profile,
    ProfileEntry, Record, Route, Source, LAUNCH_UKI, PLATFORM_SNP,
};
use serde_json::{json, Value};
use tee_market_api::{k1, StreamCode};

type Result<T> = std::result::Result<T, String>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn bytes<const N: usize>(object: &Value, name: &str) -> Result<[u8; N]> {
    let text = object[name].as_str().filter(|text| text.len() == 2 * N);
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = text
            .and_then(|text| text.get(2 * i..2 * i + 2))
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(|| format!("{name}: {N} bytes of hex are required"))?;
    }
    Ok(out)
}

fn read(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    let path = path.as_ref();
    fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn object(path: impl AsRef<Path>) -> Result<Value> {
    let path = path.as_ref();
    serde_json::from_slice(&read(path)?).map_err(|error| format!("{}: {error}", path.display()))
}

/// The code identities of the build in `directory` (K2).
fn code(directory: &Path, published: Option<&Value>, contract: &str) -> Result<StreamCode> {
    if directory.join("NOT-FOR-DEPLOYMENT").exists() {
        return Err(format!("{}: a test build", directory.display()));
    }
    let hash = |name| Ok::<_, String>(blake3(&read(directory.join(name))?));
    let wasm = hash("contract.wasm")?;
    let descriptor = hash("contract.descriptor")?;
    let Some(published) = published else {
        return Ok(k1::child_code(&wasm, &descriptor));
    };

    let entry = published["contracts"]
        .as_array()
        .and_then(|list| list.iter().find(|entry| entry["name"] == contract))
        .ok_or_else(|| format!("{contract} is not published"))?;
    let package = bytes::<32>(entry, "package_id")?;
    let code = k1::selected_code(&package, &wasm, &descriptor);
    if bytes::<32>(entry, "selected_code_id")? != code.selected_code_id {
        return Err(format!("the build of {contract} is not the published code"));
    }
    Ok(code)
}

/// K4: verify both upgrade preimages against the actual child builds before publication.
fn owner_codes(published: &Value, artifacts: &Path) -> Result<()> {
    for name in ["wallet", "boosts"] {
        let version = code(&artifacts.join(name), Some(published), name)?;
        let entry = published["contracts"]
            .as_array()
            .and_then(|list| list.iter().find(|entry| entry["name"] == name))
            .ok_or_else(|| format!("{name} is not published"))?;
        if bytes::<32>(entry, "code_hash")? != version.wasm_hash
            || bytes::<32>(entry, "descriptor_hash")? != version.descriptor_hash
        {
            return Err(format!("{name}: the upgrade hashes differ from the build"));
        }
    }
    Ok(())
}

pub fn network(
    network: &Value,
    order: &Path,
    service: &Path,
    published: Option<&Value>,
) -> Result<NetworkRelease> {
    let order = code(order, published, "sandbox-order")?;
    let service = code(service, published, "sandbox-service")?;
    Ok(NetworkRelease {
        network: bytes(network, "gosh")?,
        market_package_vector: network["packages"]
            .as_str()
            .and_then(sbc3::Vector::from_hex)
            .ok_or("packages: invalid K1 constructor")?,
        service_package: service.package_id,
        order_package: order.package_id,
        order_selected_code_id: order.selected_code_id,
        order_code_hash: order.wasm_hash,
        order_descriptor_hash: order.descriptor_hash,
    })
}

/// The manifest of `inputs` and the facts of its admission.
pub fn manifest(inputs: &Value) -> Result<(DaughterManifest, Value)> {
    let path = |name: &str| {
        let path = inputs[name].as_str();
        path.ok_or_else(|| format!("{name}: a path is required"))
    };
    let digest = |name: &str| Ok::<_, String>(sha256(&read(path(name)?)?));
    let release = NetworkRelease::from_canonical(&read(path("network_release")?)?)
        .map_err(|_| "network_release: not a canonical NetworkRelease")?;

    // The finished image: the UKI is its own release id.
    let built = Path::new(path("daughter")?);
    let record = object(built.join("release.json"))?;
    let test_build = |value: &Value| value["test_build"].as_bool().unwrap_or(false);
    if test_build(&record) != test_build(inputs) {
        return Err("daughter: test_build is not that of the inputs".into());
    }
    let release_id = bytes(&record, "release_id")?;
    if sha256(&read(built.join("tee-miner.efi"))?) != release_id {
        return Err("daughter: tee-miner.efi is not the image of release.json".into());
    }
    let artifacts = &record["daughter"]["artifacts"];
    let artifacts = Artifacts {
        rootfs_sha256: bytes(artifacts, "rootfs_sha256")?,
        runsc_sha256: bytes(artifacts, "runsc_sha256")?,
        enforcement_sha256: bytes(artifacts, "enforcement_sha256")?,
    };
    // The V10 SNP measurement object of the image: only its UKI rows.
    let policy = object(path("policy")?)?;
    let rows = policy["snp"]["uki"].as_array().filter(|r| !r.is_empty());
    let rows = rows.ok_or("policy: no UKI row")?;
    for row in rows {
        if bytes::<32>(row, "release_id")? != release_id {
            return Err("policy: a row of another image".into());
        }
    }
    let measurements = json!({"os_images": [], "uki": rows}).to_string();

    let mut profiles = Vec::new();
    for profile in inputs["profiles"]
        .as_array()
        .ok_or("profiles are required")?
    {
        let number = |name: &str| profile[name].as_u64().ok_or(format!("profile: {name}"));
        let profile = Profile {
            vcpu: number("vcpu")?,
            ram_mib: number("ram_mib")?,
            disk_mib: number("disk_mib")?,
        };
        // The measurement covers the vCPU count: a machine of another count never verifies.
        if !rows.iter().any(|row| row["vcpus"] == profile.vcpu) {
            return Err("policy: no measurement for a profile's vCPU count".into());
        }
        profiles.push(ProfileEntry { profile, artifacts });
    }
    profiles.sort_by_key(|entry| entry.profile.to_canonical());

    let hosting = HostingProfile {
        provider_id: inputs["provider"].as_str().unwrap_or_default().into(),
        route: Route::Module,
        platform: PLATFORM_SNP.into(),
        launch: LAUNCH_UKI.into(),
        adapter_release_id: digest("adapter")?,
        artifact_release_ids: vec![release_id],
        api_manifest_sha256: digest("api_manifest")?,
    };
    let vlek_miner_release = match &inputs["vlek_miner_release"] {
        Value::Null => None,
        _ => Some(bytes(inputs, "vlek_miner_release")?),
    };
    let manifest = DaughterManifest {
        network_release_sha256: release.sha256(),
        release_id,
        launch: Launch::Uki {
            image_sha256: release_id,
            measurements: measurements.into_bytes(),
            vlek_miner_release,
        },
        service_binding: release.service_binding(),
        source: Source {
            snapshot_hash: bytes(inputs, "snapshot_hash")?,
            build_inputs_sha256: digest("build_inputs")?,
        },
        build_evidence_sha256: digest("build_evidence")?,
        profiles,
        hosting_profiles: vec![hosting.clone()],
    };
    // The decoder holds every rule of the record that K3 applies.
    let canonical = manifest.to_canonical();
    if DaughterManifest::from_canonical(&canonical).as_ref() != Ok(&manifest)
        || hosting.provider_id.is_empty()
    {
        return Err("the inputs form no valid manifest".into());
    }

    // K3 `code_store.add_daughter`: the body with its nested canonical records.
    let nested = |canonical: &[u8]| serde_json::from_slice::<Value>(canonical).unwrap();
    let mut body = json!({
        "release_id": hex(&release_id),
        "platform": PLATFORM_SNP,
        "manifest_sha256": hex(&manifest.sha256()),
        "manifest": nested(&canonical),
        "network_release": nested(&release.to_canonical()),
    });
    if let Some(miner) = vlek_miner_release {
        body["vlek_miner_release"] = json!(hex(&miner));
    }
    let admission = json!({
        "add_daughter": body,
        "provider_name": hosting.provider_id,
        "adapter_sha256": hex(&hosting.adapter_release_id),
        "hosting_profile_sha256": hex(&hosting.sha256()),
        "service_binding_sha256": hex(&sha256(&release.service_binding().to_canonical())),
    });
    Ok((manifest, admission))
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data).map_err(|error| format!("{}: {error}", path.display()))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["network", facts, order, service, output, published @ ..] if published.len() <= 2 => {
            let published_args = published;
            let published = published.first().map(object).transpose()?;
            if let (Some(list), Some(path)) = (&published, published_args.get(1)) {
                owner_codes(list, path.as_ref())?;
            }
            let release = network(
                &object(facts)?,
                order.as_ref(),
                service.as_ref(),
                published.as_ref(),
            )?;
            write(output.as_ref(), &release.to_canonical())?;
            println!("network release {}", hex(&release.sha256()));
            println!("sandbox-order package {}", hex(&release.order_package));
            println!("sandbox-service package {}", hex(&release.service_package));
        }
        ["manifest", inputs, output] => {
            let (manifest, admission) = manifest(&object(inputs)?)?;
            let output = Path::new(output);
            fs::create_dir(output).map_err(|error| format!("{}: {error}", output.display()))?;
            write(
                &output.join("daughter-manifest.json"),
                &manifest.to_canonical(),
            )?;
            write(
                &output.join("admission.json"),
                admission.to_string().as_bytes(),
            )?;
            println!("daughter release {}", hex(&manifest.release_id));
            println!("manifest {}", hex(&manifest.sha256()));
        }
        _ => {
            return Err(
                "usage: release network NETWORK_JSON ORDER_CODE SERVICE_CODE OUTPUT \
                        [PUBLISHED] | manifest INPUTS_JSON OUTPUT_DIR"
                    .into(),
            )
        }
    }
    Ok(())
}
