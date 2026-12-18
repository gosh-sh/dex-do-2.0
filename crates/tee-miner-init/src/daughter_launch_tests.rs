use super::{daughter_inputs, machine_id, read_daughter_locator};
use std::{
    env, fs,
    path::Path,
    process,
    sync::atomic::{AtomicUsize, Ordering},
};
use tee_miner_provider_api::daughter_locator;

const CLOUD_CONFIG: &[u8] = b"#cloud-config\n{}\n";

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
        "#cloud-config\n# gosh-sandbox-r2-locator-v1\n# {}0000000000000102\n{{}}",
        "a3".repeat(32)
    );
    assert_eq!(daughter_locator::envelope(&locator()), wire);
    assert_eq!(daughter_locator::parse(wire.as_bytes()), Ok(locator()));
}

#[test]
fn module_startup_stages_locator_and_observations_without_the_three_json_files() {
    seed(|cidata| {
        fs::write(cidata.join("user-data"), CLOUD_CONFIG).unwrap();
        fs::write(
            cidata.join("vendor-data"),
            daughter_locator::envelope(&locator()),
        )
        .unwrap();
        fs::write(
            cidata.join("meta-data"),
            "instance-id: '10001'\nlocal-hostname: daughter\n",
        )
        .unwrap();
        let runtime = cidata.join("runtime");
        let etc = cidata.join("etc");
        let ip = "8.8.8.8".parse().unwrap();
        daughter_inputs(cidata, &runtime, &etc, ip).unwrap();
        assert_eq!(fs::read(runtime.join("r2-locator")).unwrap(), locator());
        assert_eq!(fs::read(runtime.join("machine-id")).unwrap(), b"10001");
        assert_eq!(fs::read(runtime.join("public-ip")).unwrap(), b"8.8.8.8");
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
            fs::write(cidata.join(name), daughter_locator::envelope(&locator())).unwrap();
            assert_eq!(read_daughter_locator(cidata).unwrap(), Some(locator()));
        });
    }
    seed(|cidata| {
        for name in ["user-data", "vendor-data"] {
            fs::write(cidata.join(name), daughter_locator::envelope(&locator())).unwrap();
        }
        assert!(read_daughter_locator(cidata)
            .unwrap_err()
            .to_string()
            .contains("duplicate"));
    });
}

#[test]
fn no_cloud_refuses_malformed_and_legacy_envelopes() {
    let wire = daughter_locator::envelope(&locator());
    for candidate in [
        wire.replace("locator-v1", "locator-v2"),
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
        assert_eq!(read_daughter_locator(cidata).unwrap(), None);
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

#[test]
fn the_console_identity_requires_one_canonical_instance_id() {
    for blank_or_foreign in [
        "",
        "local-hostname: 10001",
        "instance-id: 10001\ninstance-id: 8",
        "instance-id: iid-10001",
        "instance-id: 010001",
        "instance-id: 0",
        "instance-id: -10001",
        "instance-id: '10001",
    ] {
        assert_eq!(machine_id(blank_or_foreign), None);
    }
    assert_eq!(machine_id("instance-id: 10001\n"), Some(10001));
    assert_eq!(machine_id("instance-id: \"10001\"\n"), Some(10001));
}
