//! The measured loader's release checks (GOSH Sandbox Interfaces §3).
//!
//! The daughter manifest must open the pinned NetworkRelease and match its
//! service/order/sponsor binding; the selected ProfileEntry is the one of the launched
//! profile, and the actual rootfs, runsc and enforcement bytes must hash to its
//! Artifacts ("measured loader verifies actual rootfs, runsc and enforcement bytes ...
//! not merely their reported digests"). Session.artifacts is the result. The
//! daughter opens the publication at K3 before applying these local checks.

use sandbox_records::{
    crypto::sha256, Artifacts, DaughterManifest, NetworkRelease, Profile, Record,
};

/// The actual bytes the loader is about to use.
pub struct Loaded<'a> {
    pub rootfs: &'a [u8],
    pub runsc: &'a [u8],
    pub enforcement: &'a [u8],
}

/// The Artifacts of the launched `profile`, or `Err` when any binding or byte differs.
pub fn select(
    manifest: &DaughterManifest,
    release: &NetworkRelease,
    profile: &Profile,
    loaded: &Loaded<'_>,
) -> Result<Artifacts, &'static str> {
    if manifest.network_release_sha256 != release.sha256() {
        return Err("the manifest opens another network release");
    }
    let binding = &manifest.service_binding;
    if (
        binding.service_package,
        binding.order_package,
        binding.sponsor,
    ) != (
        release.service_package,
        release.order_package,
        release.sponsor,
    ) {
        return Err("the manifest binds another service");
    }
    let entry = manifest
        .profiles
        .iter()
        .find(|entry| &entry.profile == profile)
        .ok_or("the launched profile is not in the manifest")?;
    let actual = Artifacts {
        rootfs_sha256: sha256(loaded.rootfs),
        runsc_sha256: sha256(loaded.runsc),
        enforcement_sha256: sha256(loaded.enforcement),
    };
    if actual != entry.artifacts {
        return Err("an artifact differs from the manifest");
    }
    Ok(actual)
}
