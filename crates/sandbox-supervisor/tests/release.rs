//! The measured loader's release checks (Interfaces §3): the manifest opens the pinned
//! NetworkRelease and its service binding, and the selected ProfileEntry's artifact
//! digests match the actual rootfs, runsc and enforcement bytes.

use sandbox_records::{
    crypto::sha256, Artifacts, DaughterManifest, Launch, NetworkRelease, Profile, ProfileEntry,
    Record, ServiceBinding, Source,
};
use sandbox_supervisor::release::{select, Loaded};

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [0x41; 32],
        market_package_vector: [7; sandbox_records::sbc3::VECTOR_LEN].into(),
        service_package: [1; 32],
        order_package: [2; 32],
        order_selected_code_id: [4; 32],
        order_code_hash: [5; 32],
        order_descriptor_hash: [6; 32],
    }
}

fn profile(vcpu: u64) -> Profile {
    Profile {
        vcpu,
        ram_mib: 4096,
        disk_mib: 8192,
    }
}

const ROOTFS: &[u8] = b"rootfs";
const RUNSC: &[u8] = b"runsc";
const ENFORCEMENT: &[u8] = b"enforcement";

fn artifacts() -> Artifacts {
    Artifacts {
        rootfs_sha256: sha256(ROOTFS),
        runsc_sha256: sha256(RUNSC),
        enforcement_sha256: sha256(ENFORCEMENT),
    }
}

fn manifest() -> DaughterManifest {
    DaughterManifest {
        network_release_sha256: release().sha256(),
        release_id: [9; 32],
        launch: Launch::Uki {
            image_sha256: [8; 32],
            measurements: vec![1],
            vlek_miner_release: None,
        },
        service_binding: ServiceBinding {
            service_package: [1; 32],
            order_package: [2; 32],
        },
        source: Source {
            snapshot_hash: [0xaa; 32],
            build_inputs_sha256: [0xbb; 32],
        },
        build_evidence_sha256: [0xcc; 32],
        hosting_profiles: vec![sandbox_records::HostingProfile {
            provider_id: "vpsbg".into(),
            route: sandbox_records::Route::Module,
            platform: "snp".into(),
            launch: "uki".into(),
            adapter_release_id: [0x41; 32],
            artifact_release_ids: vec![[9; 32]],
            api_manifest_sha256: [0x42; 32],
        }],
        profiles: vec![
            ProfileEntry {
                profile: profile(2),
                artifacts: artifacts(),
            },
            ProfileEntry {
                profile: profile(4),
                artifacts: Artifacts {
                    rootfs_sha256: [0; 32],
                    ..artifacts()
                },
            },
        ],
    }
}

fn loaded() -> Loaded<'static> {
    Loaded {
        rootfs: ROOTFS,
        runsc: RUNSC,
        enforcement: ENFORCEMENT,
    }
}

#[test]
fn the_entry_of_the_launched_profile_with_matching_bytes_is_selected() {
    assert_eq!(
        select(&manifest(), &release(), &profile(2), &loaded()),
        Ok(artifacts())
    );
}

#[test]
fn a_foreign_release_binding_profile_or_artifact_is_refused() {
    let mut other = release();
    other.service_package = [0; 32];
    assert!(select(&manifest(), &other, &profile(2), &loaded()).is_err());
    // Interfaces §3: other release bytes under the same service binding: only the hash differs.
    let mut other = release();
    other.order_code_hash[0] ^= 1;
    assert!(select(&manifest(), &other, &profile(2), &loaded()).is_err());
    let mut m = manifest();
    m.service_binding.order_package = [0; 32];
    assert!(select(&m, &release(), &profile(2), &loaded()).is_err());
    assert!(select(&manifest(), &release(), &profile(3), &loaded()).is_err());
    // The listed digest of the 4-vCPU entry does not match the actual rootfs.
    assert!(select(&manifest(), &release(), &profile(4), &loaded()).is_err());
    for bytes in [
        Loaded {
            rootfs: b"x",
            ..loaded()
        },
        Loaded {
            runsc: b"x",
            ..loaded()
        },
        Loaded {
            enforcement: b"x",
            ..loaded()
        },
    ] {
        assert!(select(&manifest(), &release(), &profile(2), &bytes).is_err());
    }
}
