use super::{daughter_inputs, read_launch_data};
use std::{
    env, fs,
    path::Path,
    process,
    sync::atomic::{AtomicUsize, Ordering},
};
use tee_miner_provider_api::daughter_locator;

const CLOUD_CONFIG: &[u8] = b"#cloud-config\n{}\n";
/// The console number of the server that holds the seed.
const MACHINE: u64 = 0x1234;
const PORT: u16 = 0x5ba0;

fn locator() -> [u8; 40] {
    let mut locator = [0xa3; 40];
    locator[32..].copy_from_slice(&258u64.to_be_bytes());
    locator
}

fn seed(test: impl FnOnce(&Path)) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = env::temp_dir().join(format!(
        "tee-miner-init-cidata-{}-{}",
        process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path).unwrap();
    test(&path);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn the_production_locator_is_accepted() {
    let wire = format!(
        "#cloud-config\n# gosh-sandbox-r2-locator-v3\n# {}000000000000010200000000000012345ba0\n{{}}",
        "a3".repeat(32)
    );
    assert_eq!(daughter_locator::envelope(&locator(), MACHINE, PORT), wire);
    assert_eq!(
        daughter_locator::parse(wire.as_bytes()),
        Ok((locator(), MACHINE, PORT))
    );
}

#[test]
fn module_startup_stages_locator_and_observations_without_the_three_json_files() {
    seed(|cidata| {
        // VPSBG's own files: its cloud-config, and an instance-id that names no console server.
        fs::write(
            cidata.join("user-data"),
            "#cloud-config\nhostname: daughter\npassword: synthetic\nchpasswd: {expire: false}\n",
        )
        .unwrap();
        fs::write(
            cidata.join("vendor-data"),
            daughter_locator::envelope(&locator(), MACHINE, PORT),
        )
        .unwrap();
        fs::write(
            cidata.join("meta-data"),
            "instance-id: 8371651bd6dffc5896b515373b9e510bb0868561\n",
        )
        .unwrap();
        let runtime = cidata.join("runtime");
        let etc = cidata.join("etc");
        let ip = "8.8.8.8".parse().unwrap();
        daughter_inputs(cidata, &runtime, &etc, ip).unwrap();
        assert_eq!(fs::read(runtime.join("r2-locator")).unwrap(), locator());
        assert_eq!(fs::read(runtime.join("machine-id")).unwrap(), b"4660");
        assert_eq!(fs::read(runtime.join("public-ip")).unwrap(), b"8.8.8.8");
        assert_eq!(fs::read(runtime.join("port")).unwrap(), b"23456");
        assert!(!etc.exists());
        assert!(!runtime.join("boot-input.json").exists());

        // A module seed has the same authority even when the host supplies stale files.
        for name in [
            "boot-input.json",
            "network-release.json",
            "daughter-manifest.json",
        ] {
            fs::write(cidata.join(name), b"untrusted configuration").unwrap();
        }
        let other = cidata.join("other");
        daughter_inputs(cidata, &other, &etc, ip).unwrap();
        assert_eq!(fs::read(other.join("r2-locator")).unwrap(), locator());
        assert!(!other.join("boot-input.json").exists());
        assert!(!etc.exists());
    });
}

#[test]
fn no_cloud_accepts_one_locator_in_either_file_and_refuses_two() {
    for name in ["user-data", "vendor-data"] {
        seed(|cidata| {
            fs::write(
                cidata.join(name),
                daughter_locator::envelope(&locator(), MACHINE, PORT),
            )
            .unwrap();
            assert_eq!(
                read_launch_data(cidata).unwrap(),
                Some((locator(), MACHINE, PORT))
            );
        });
    }
    seed(|cidata| {
        for name in ["user-data", "vendor-data"] {
            fs::write(
                cidata.join(name),
                daughter_locator::envelope(&locator(), MACHINE, PORT),
            )
            .unwrap();
        }
        assert!(read_launch_data(cidata)
            .unwrap_err()
            .to_string()
            .contains("duplicate"));
    });
}

#[test]
fn no_cloud_refuses_malformed_and_legacy_envelopes() {
    let wire = daughter_locator::envelope(&locator(), MACHINE, PORT);
    for candidate in [
        wire.replace("locator-v3", "locator-v2"),
        format!(
            "#cloud-config\n# gosh-sandbox-r2-locator-v2\n# {}00000000000001020000000000001234\n{{}}",
            "a3".repeat(32)
        ),
        wire.replace("0000000000001234", "0000000000000000"),
        wire.replace("0000000000000102", "0000000000000000"),
        wire.replace("5ba0", "03ff"),
        wire.replace("0000000000001234", ""),
        wire.replace("5ba0", "5ba"),
        wire.replace("5ba0", "5ba00"),
        wire.replace("a3a3", "A3A3"),
        wire.replace("a3a3", "a3"),
        wire.replace("# a3", "#  a3"),
        wire.replace('\n', "\r\n"),
        format!("{wire}\n"),
        wire.replace("{}", "write_files: []"),
        format!("{wire}\n{wire}"),
        "#cloud-config\n# gosh-sandbox-daughter-inputs-v1\n# [\"{}\",\"{}\",\"{}\"]\n{}".into(),
    ] {
        assert!(daughter_locator::parse(candidate.as_bytes()).is_err());
    }
    seed(|cidata| {
        fs::write(cidata.join("user-data"), CLOUD_CONFIG).unwrap();
        assert_eq!(read_launch_data(cidata).unwrap(), None);
        let error = daughter_inputs(
            cidata,
            &cidata.join("runtime"),
            &cidata.join("etc"),
            "8.8.8.8".parse().unwrap(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("missing original R2 locator"));
    });
}
