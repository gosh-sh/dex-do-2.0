//! The daughter image's input locations and the host's Boot inputs (GOSH Sandbox §3,
//! §4 Boot; Interfaces §3, §4.2).
//!
//! Like the miner's image (T §3.5), the measured image holds its release inputs at
//! fixed paths. X14 derives module placement and the requested Profile from the
//! original native order. The selected endpoint, allocation identity and typed
//! collateral open facts about the actual allocation for independent appraisal.

use rand_core::{OsRng, RngCore};
use sandbox_records::{
    canon::{self, Origin, Reader},
    Boot, BootKey, Placement, Profile, Record,
};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

pub const CONFIG: &str = "/etc/gosh-sandbox";

/// The approved NetworkRelease bytes (Interfaces §3 release input).
pub const NETWORK_RELEASE: &str = "/etc/gosh-sandbox/network-release.json";
/// The canonical DaughterManifest of this daughter release (Interfaces §3, Security Protocol S7).
pub const MANIFEST: &str = "/etc/gosh-sandbox/daughter-manifest.json";
/// The chain reading's network inputs: the seller program's `network.json` and the
/// files it names (T §3.5, §15), in this image directory.
pub const NETWORK: &str = "/etc/gosh-sandbox/network";
/// The key-file directory of the chain reading, on a memory-only filesystem (T §16).
pub const KEYS: &str = "/run/gosh-sandbox/keys";
/// The workload rootfs, a tar archive whose bytes `Artifacts.rootfs_sha256` commits.
pub const ROOTFS: &str = "/usr/share/gosh-sandbox/rootfs.tar";
/// The enforcement bytes that `Artifacts.enforcement_sha256` commits.
pub const ENFORCEMENT: &str = "/usr/share/gosh-sandbox/enforcement";
/// The reconstructed module inputs, or the direct VLEK route's existing opening.
pub const HOST: &str = "/run/gosh-sandbox/boot-input.json";
pub const RUNTIME: &str = "/run/gosh-sandbox";
pub const R2_LOCATOR: &str = "r2-locator";
pub const PUBLIC_IP: &str = "public-ip";
pub const PORT: &str = "port";
pub const MACHINE_ID: &str = "machine-id";
/// The runsc state, the OCI bundle and envd's socket directory of the one launch.
pub const LAUNCH: &str = "/run/gosh-sandbox/launch";
/// The tar of the measured image, which unpacks the verified rootfs bytes.
pub const TAR: &str = "/usr/bin/tar";

/// The Boot input representation at the fixed S7 path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub placement: Placement,
    pub endpoint: Origin,
    pub key: BootKey,
    /// Interfaces §4: the key of the parent on the direct VLEK route, which the renter names.
    pub parent_pubkey: Option<[u8; 32]>,
    /// The offered profile, one of the manifest's ProfileEntry profiles.
    pub profile: Profile,
    /// The exact verification input of the platform's evidence (Interfaces §4.2).
    pub collateral: Vec<Vec<u8>>,
}

impl Host {
    /// The Boot of this start (GOSH Sandbox §4), with its random nonce.
    pub fn boot(
        &self,
        network: [u8; 32],
        daughter_release: [u8; 32],
        tls_spki_sha256: [u8; 32],
    ) -> Boot {
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        Boot {
            network,
            placement: self.placement.clone(),
            daughter_release,
            profile: self.profile,
            tls_spki_sha256,
            endpoint: self.endpoint,
            nonce,
            key: self.key,
        }
    }

    pub fn to_canonical(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut object = canon::obj(&mut bytes);
        if let BootKey::AssignmentPubkey(key) = &self.key {
            canon::hex(object.key("assignment_pubkey"), key);
        }
        canon::array(
            object.key("collateral"),
            &self.collateral,
            |out, opening| {
                canon::hex(out, opening);
            },
        );
        self.endpoint.encode(object.key("endpoint"));
        if let BootKey::MachineIdSha256(identity) = &self.key {
            canon::hex(object.key("machine_id_sha256"), identity);
        }
        if let Some(key) = &self.parent_pubkey {
            canon::hex(object.key("parent_pubkey"), key);
        }
        self.placement.encode(object.key("placement"));
        self.profile.encode(object.key("profile"));
        object.end();
        bytes
    }

    /// Canonical `{assignment_pubkey?,collateral,endpoint,machine_id_sha256?,parent_pubkey?,
    /// placement,profile}`, with `assignment_pubkey` and `parent_pubkey` exactly for VLEK and
    /// `machine_id_sha256` exactly for module placement (GOSH Sandbox §4 Boot).
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let bad = |_| "invalid host inputs".to_owned();
        let mut reader = Reader::new(bytes).map_err(bad)?;
        let mut o = reader.obj().map_err(bad)?;
        let assignment = if o.has("assignment_pubkey") {
            Some(
                o.key("assignment_pubkey")
                    .and_then(|r| r.hex())
                    .map_err(bad)?,
            )
        } else {
            None
        };
        let collateral = o
            .key("collateral")
            .and_then(|r| r.array(|r| r.hex_var()))
            .map_err(bad)?;
        let endpoint = o.key("endpoint").and_then(Origin::decode).map_err(bad)?;
        let machine = if o.has("machine_id_sha256") {
            Some(
                o.key("machine_id_sha256")
                    .and_then(|r| r.hex())
                    .map_err(bad)?,
            )
        } else {
            None
        };
        let parent_pubkey = if o.has("parent_pubkey") {
            Some(o.key("parent_pubkey").and_then(|r| r.hex()).map_err(bad)?)
        } else {
            None
        };
        let placement = o
            .key("placement")
            .and_then(Placement::decode)
            .map_err(bad)?;
        let profile = o.key("profile").and_then(Profile::decode).map_err(bad)?;
        o.end().map_err(bad)?;
        reader.finish().map_err(bad)?;
        let key = match (&placement, assignment, parent_pubkey, machine) {
            (Placement::Vlek { .. }, Some(k), Some(_), None) => BootKey::AssignmentPubkey(k),
            (Placement::Module { .. }, None, None, Some(h)) => BootKey::MachineIdSha256(h),
            _ => return Err("invalid host inputs".to_owned()),
        };
        Ok(Self {
            placement,
            endpoint,
            key,
            parent_pubkey,
            profile,
            collateral,
        })
    }
}

/// The daughter's actual vCPUs and the memory it has for a lease.
#[derive(Debug, PartialEq, Eq)]
pub struct Machine {
    pub vcpu: u64,
    pub memory_mib: u64,
}

impl Machine {
    /// The observed resources with a workspace of `disk_mib`. The workspace is guest-private
    /// memory (GOSH Sandbox §1) dedicated to its quota, so only the rest of the memory is RAM
    /// (Security Protocol S7); none is left when the quota does not fit.
    pub fn with_workspace(&self, disk_mib: u64) -> Profile {
        Profile {
            vcpu: self.vcpu,
            ram_mib: self.memory_mib.saturating_sub(disk_mib),
            disk_mib,
        }
    }
}

/// The daughter's vCPUs and `MemAvailable` of `/proc/meminfo` in MiB: the memory that the
/// kernel, the unpacked image and the supervisor leave. Nothing evicts them for a lease, so
/// `MemTotal` would promise memory that the guest does not have.
pub fn observed(meminfo: &str, vcpu: u64) -> Result<Machine, String> {
    let kib: u64 = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse().ok())
        .ok_or("no MemAvailable")?;
    let memory_mib = kib / 1024;
    if vcpu == 0 || memory_mib == 0 {
        return Err("no resources".to_owned());
    }
    Ok(Machine { vcpu, memory_mib })
}

/// Unpacks exactly the verified `rootfs` bytes into the empty directory `into`.
pub fn unpack(tar: &Path, rootfs: &[u8], into: &Path) -> Result<(), String> {
    let mut child = Command::new(tar)
        .arg("-x")
        .arg("-f")
        .arg("-")
        .arg("-C")
        .arg(into)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cannot start tar")?;
    let written = child
        .stdin
        .take()
        .ok_or("no tar input")
        .and_then(|mut input| {
            input
                .write_all(rootfs)
                .map_err(|_| "cannot write tar input")
        });
    let status = child.wait().map_err(|_| "tar failed")?;
    written?;
    if !status.success() {
        return Err("cannot unpack the rootfs".to_owned());
    }
    Ok(())
}
