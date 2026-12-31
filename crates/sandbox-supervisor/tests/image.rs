//! The daughter's host inputs and image helpers (GOSH Sandbox §4 Boot; Interfaces §3).

use sandbox_records::{
    canon::{self, Origin},
    BootKey, Placement, Profile, Record,
};
use sandbox_supervisor::image::{observed, unpack, Host, Machine};
use std::process::Command;

fn vlek() -> Placement {
    Placement::Vlek {
        hosting_profile_sha256: [0x9d; 32],
        csp_id: b"csp".to_vec(),
        allocation_id: b"allocation-1".to_vec(),
    }
}

fn module() -> Placement {
    Placement::Module {
        hosting_profile_sha256: [0x9d; 32],
        module_operator: [3; 32],
        order: 7,
        ordering_wallet: [4; 64],
        provider: 1,
    }
}

fn host_json(key: Option<(&str, [u8; 32])>, placement: &Placement) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    if let Some(("assignment_pubkey", k)) = key {
        canon::hex(w.key("assignment_pubkey"), &k);
    }
    canon::array(w.key("collateral"), &[vec![1u8, 2], vec![3]], |o, c| {
        canon::hex(o, c)
    });
    Origin("203.0.113.7".parse().unwrap(), 23456).encode(w.key("endpoint"));
    if let Some(("machine_id_sha256", k)) = key {
        canon::hex(w.key("machine_id_sha256"), &k);
    }
    if let Placement::Vlek { .. } = placement {
        canon::hex(w.key("parent_pubkey"), &[7; 32]);
    }
    placement.encode(w.key("placement"));
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 8192,
    }
    .encode(w.key("profile"));
    w.end();
    o
}

/// Interfaces §2: `H(Boot)` is public and so is every member of Boot but the endpoint and the
/// nonce. Trying every port of the right IP finds the endpoint only with the nonce of that start.
#[test]
fn the_public_boot_digest_gives_no_endpoint() {
    let host = Host::parse(&host_json(Some(("assignment_pubkey", [9; 32])), &vlek())).unwrap();
    let start = || host.boot([1; 32], [2; 32], [3; 32]);
    let boot = start();
    assert_ne!(boot.nonce, start().nonce);
    assert_ne!(boot.nonce, [0; 32]);
    let search = |nonce| {
        let mut tried = start();
        tried.nonce = nonce;
        let mut ports = 1024..=u16::MAX;
        ports.find(|port| {
            tried.endpoint.1 = *port;
            tried.sha256() == boot.sha256()
        })
    };
    assert_eq!(search(boot.nonce), Some(boot.endpoint.1));
    assert_eq!(search([0; 32]), None);
}

#[test]
fn host_inputs_bind_the_key_of_their_placement() {
    let host = Host::parse(&host_json(Some(("assignment_pubkey", [9; 32])), &vlek())).unwrap();
    assert_eq!(host.key, BootKey::AssignmentPubkey([9; 32]));
    assert_eq!(host.parent_pubkey, Some([7; 32]));
    assert_eq!(host.placement, vlek());
    assert_eq!(host.collateral, vec![vec![1, 2], vec![3]]);
    assert_eq!(host.endpoint.text(), "https://203.0.113.7:23456");
    assert_eq!(
        host.profile,
        Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 8192
        }
    );
    let host = Host::parse(&host_json(Some(("machine_id_sha256", [8; 32])), &module())).unwrap();
    assert_eq!(host.key, BootKey::MachineIdSha256([8; 32]));
    assert_eq!(host.parent_pubkey, None);
    // VLEK needs the assignment key, module the machine id, and nothing else.
    for (key, placement) in [
        (Some(("machine_id_sha256", [8; 32])), vlek()),
        (Some(("assignment_pubkey", [9; 32])), module()),
        (None, vlek()),
        (None, module()),
    ] {
        assert!(Host::parse(&host_json(key, &placement)).is_err());
    }
    let mut extra = host_json(Some(("assignment_pubkey", [9; 32])), &vlek());
    extra.pop();
    extra.extend_from_slice(b",\"z\":1}");
    assert!(Host::parse(&extra).is_err());
}

#[test]
fn observed_resources_are_the_actual_vcpus_and_memory() {
    let meminfo = "MemTotal: 8388608 kB\nMemFree: 100 kB\nMemAvailable:    4194304 kB\n";
    assert_eq!(
        observed(meminfo, 2).unwrap(),
        Machine {
            vcpu: 2,
            memory_mib: 4096
        }
    );
    assert!(observed(meminfo, 0).is_err());
    assert!(observed("MemFree: 1 kB\n", 2).is_err());
}

/// Security Protocol S7: the workspace quota is dedicated memory, so RAM and disk must fit the
/// machine together.
#[test]
fn the_memory_holds_the_ram_and_the_workspace_together() {
    let machine = Machine {
        vcpu: 1,
        memory_mib: 1508,
    };
    let fits = |ram_mib, disk_mib| {
        let requested = Profile {
            vcpu: 1,
            ram_mib,
            disk_mib,
        };
        machine.with_workspace(disk_mib).covers(&requested)
    };
    assert_eq!(
        machine.with_workspace(512),
        Profile {
            vcpu: 1,
            ram_mib: 996,
            disk_mib: 512
        }
    );
    assert!(fits(768, 512));
    assert!(fits(996, 512));
    assert!(!fits(1024, 512));
    assert!(!fits(768, 1508));
    assert!(!fits(1, u64::MAX));
}

#[test]
fn the_verified_rootfs_bytes_are_unpacked() {
    let source = tempfile::tempdir().unwrap();
    std::fs::create_dir(source.path().join("etc")).unwrap();
    std::fs::write(source.path().join("etc/marker"), b"rootfs").unwrap();
    let archive = tempfile::tempdir().unwrap();
    let tar = archive.path().join("rootfs.tar");
    assert!(Command::new("/usr/bin/tar")
        .arg("-cf")
        .arg(&tar)
        .arg("-C")
        .arg(source.path())
        .arg("etc")
        .status()
        .unwrap()
        .success());
    let bytes = std::fs::read(&tar).unwrap();
    let into = tempfile::tempdir().unwrap();
    unpack("/usr/bin/tar".as_ref(), &bytes, into.path()).unwrap();
    assert_eq!(
        std::fs::read(into.path().join("etc/marker")).unwrap(),
        b"rootfs"
    );
    let broken = tempfile::tempdir().unwrap();
    assert!(unpack("/usr/bin/tar".as_ref(), b"not a tar archive", broken.path()).is_err());
}

/// Extensions X14 "The canonical boot-input.json representation": the two texts as the canon
/// writes them, one of a module placement and one of a direct VLEK placement; no member is free.
#[test]
fn the_boot_input_is_the_written_text_of_its_placement() {
    let hex = |byte: &str, n: usize| byte.repeat(n);
    let endpoint = r#""endpoint":"https://203.0.113.7:23456""#.to_owned();
    let profile = r#""profile":{"disk_mib":"8192","ram_mib":"4096","vcpu":"2"}"#.to_owned();
    let collateral = r#""collateral":["0102","03"]"#.to_owned();
    let of_module = format!(
        r#""placement":{{"hosting_profile_sha256":"{}","kind":"module","module_operator":"{}","order":"7","ordering_wallet":"{}","provider":"1"}}"#,
        hex("9d", 32),
        hex("03", 32),
        hex("04", 64)
    );
    let direct = format!(
        r#""placement":{{"allocation_id":"616c6c6f636174696f6e2d31","csp_id":"637370","hosting_profile_sha256":"{}","kind":"vlek"}}"#,
        hex("9d", 32)
    );
    let machine = format!(r#""machine_id_sha256":"{}""#, hex("08", 32));
    let assignment = format!(r#""assignment_pubkey":"{}""#, hex("09", 32));
    let parent = format!(r#""parent_pubkey":"{}""#, hex("07", 32));
    let expected = |placement, key, parent_pubkey| Host {
        placement,
        endpoint: Origin("203.0.113.7".parse().unwrap(), 23456),
        key,
        parent_pubkey,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 8192,
        },
        collateral: vec![vec![1, 2], vec![3]],
    };
    let common = (collateral, endpoint, profile);
    for (members, host) in [
        (
            vec![&common.0, &common.1, &machine, &of_module, &common.2],
            expected(module(), BootKey::MachineIdSha256([8; 32]), None),
        ),
        (
            vec![
                &assignment,
                &common.0,
                &common.1,
                &parent,
                &direct,
                &common.2,
            ],
            expected(vlek(), BootKey::AssignmentPubkey([9; 32]), Some([7; 32])),
        ),
    ] {
        let members: Vec<&str> = members.into_iter().map(String::as_str).collect();
        let text = format!("{{{}}}", members.join(","));
        assert_eq!(Host::parse(text.as_bytes()).unwrap(), host);
        assert_eq!(String::from_utf8(host.to_canonical()).unwrap(), text);
        for n in 0..members.len() {
            let mut fewer = members.clone();
            fewer.remove(n);
            let text = format!("{{{}}}", fewer.join(","));
            assert!(Host::parse(text.as_bytes()).is_err(), "{}", members[n]);
        }
    }
}
