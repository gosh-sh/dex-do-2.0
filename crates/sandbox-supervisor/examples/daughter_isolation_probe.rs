//! Test-only stand-in for the daughter supervisor, for `deploy/uki/test_qemu_daughter.py`.
//!
//! The test builds this example for the static musl target and packages it only into the
//! test guest's initrd in place of `/usr/bin/sandbox-supervisor`, never into a release. It
//! unpacks the measured image's rootfs as the supervisor does ([`image::unpack`]), starts it
//! through the supervisor's own [`Runsc`] (the launcher's OCI configuration, run flags, envd
//! command and envd socket directories), and then shows inside gVisor what each workload
//! user of [`launcher::WORKLOAD_USERS`] reaches (GOSH Sandbox §1 "Separate users", §9
//! "Enclave secret custody"). Every workload process starts through the supervisor's
//! gateway and the image's envd, as a renter's command does; only the check of root inside
//! the sandbox uses `runsc exec`, because no workload request can select root. Each report
//! line goes to the console.
//!
//! No step waits on a timer: readiness is polled by running the next command.

#[path = "common/envd.rs"]
mod envd;

use envd::Client;
use sandbox_records::Profile;
use sandbox_supervisor::{
    image,
    launcher::{self, Egress, Launch, Runsc, WORKLOAD_USERS},
    lease::Workload,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

/// A secret of the trusted supervisor on the daughter, and in its environment.
const SUPERVISOR_SECRET: &str = "supervisor-secret-7f3a";
const KEY_FILE: &str = "/run/gosh-sandbox/probe-key";
/// The secrets of the second workload user's scope.
const FILE_SECRET: &str = "user1-file-secret-91c2";
const ENV_SECRET: &str = "user1-env-secret-55d0";
/// The rotated value of the second user's file secret.
const ROTATED_SECRET: &str = "user1-file-secret-rotated-3be8";

fn report(name: &str, ok: bool, detail: &str) {
    println!(
        "daughter-probe {name}: {} {detail}",
        if ok { "ok" } else { "FAIL" }
    );
}

/// `runsc exec` of `script` in the sandbox as root.
fn exec_root(launch: &Launch, script: &str) -> String {
    let root = format!("--root={}", launch.root.display());
    let mut command = Command::new(launcher::RUNSC);
    command.args([
        root.as_str(),
        "exec",
        "--user",
        "0:0",
        &launch.id,
        "/bin/sh",
        "-c",
        script,
    ]);
    match command.stdin(Stdio::null()).output() {
        Ok(o) => format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
        .trim()
        .replace('\n', " | "),
        Err(error) => error.to_string(),
    }
}

fn main() {
    // The supervisor's own launch directory, which init prepares for runsc.
    let base = Path::new(image::LAUNCH);
    let launch = || Launch {
        root: base.join("runsc"),
        bundle: base.join("bundle"),
        id: "lease".to_owned(),
        envd_dir: base.join("envd"),
    };
    // The supervisor's own secret, as root-only key files are on the daughter.
    fs::create_dir_all("/run/gosh-sandbox").unwrap();
    fs::write(KEY_FILE, SUPERVISOR_SECRET).unwrap();
    fs::set_permissions(KEY_FILE, fs::Permissions::from_mode(0o600)).unwrap();
    std::env::set_var("PROBE_SUPERVISOR_SECRET", SUPERVISOR_SECRET);
    // The launch directories and the rootfs exactly as the supervisor's main makes them.
    let lease = launch();
    fs::create_dir_all(&lease.root).unwrap();
    launcher::envd_dir(&lease.envd_dir, 0, 0).unwrap();
    for (name, id) in WORKLOAD_USERS {
        launcher::envd_dir(&lease.user_envd_dir(name), id, id).unwrap();
    }
    launcher::inference_dir(&lease.inference_dir()).unwrap();
    let rootfs_dir = lease.bundle.join("rootfs");
    fs::create_dir_all(&rootfs_dir).unwrap();
    let rootfs = fs::read(image::ROOTFS).unwrap();
    let unpacked = image::unpack(Path::new(image::TAR), &rootfs, &rootfs_dir);
    report("rootfs", unpacked.is_ok(), &format!("{unpacked:?}"));
    let client = Client::new(&lease);
    let workload = Runsc::new(launcher::RUNSC.into(), lease, Egress::measured());
    let requested = Profile {
        vcpu: 1,
        ram_mib: 256,
        disk_mib: 64,
    };
    let started = workload.start(&requested, None);
    if started.is_ok() {
        // envd answers once its command made the homes and started it.
        let ready = client.ready(WORKLOAD_USERS[0].0, "test -d /home/user1");
        report("runsc-run", ready.ok, &ready.output);
        // Security Protocol S7: the workspace quota is dedicated, beside the RAM. One process
        // holds most of the RAM while the workspace is nearly full.
        let home = "/home/user/fill";
        let fill =
            |of: &str, mib: u64| format!("/bin/busybox dd if=/dev/zero of={of} bs={mib}M count=1");
        let script = format!(
            "{} && {} && /bin/busybox rm {home}",
            fill(home, requested.disk_mib * 9 / 10),
            fill("/dev/null", requested.ram_mib * 9 / 10)
        );
        let full = client.run(WORKLOAD_USERS[0].0, &script, &[], false);
        report("ram-and-workspace", full.ok, &full.output);
        checks(&launch(), &client);
        out_of_memory();
    } else {
        report("runsc-run", false, &format!("{started:?}"));
    }
    let stopped = workload.stop();
    report("runsc-stop", stopped.is_ok(), &format!("{stopped:?}"));
    println!("daughter-probe: done");
}

/// This process takes the guest's whole memory, far more than the sandbox holds, as the
/// supervisor could in the worst case: the kernel ends the sandbox and not this process.
fn out_of_memory() {
    let sentry = fs::read_dir("/proc").unwrap().flatten().find(|entry| {
        fs::read_to_string(entry.path().join("comm")).is_ok_and(|name| name == "gvisor_sentry\n")
    });
    let Some(sentry) = sentry.map(|entry| entry.path()) else {
        return report("oom-ends-sandbox", false, "no sandbox process");
    };
    let score = fs::read_to_string(sentry.join("oom_score_adj")).unwrap_or_default();
    let mut held = Vec::new();
    while fs::read_to_string(sentry.join("statm")).is_ok_and(|size| !size.starts_with("0 ")) {
        held.push(std::hint::black_box(vec![1u8; 4 << 20]));
    }
    let detail = format!("oom_score_adj {} held {} MiB", score.trim(), held.len() * 4);
    report("oom-ends-sandbox", true, &detail);
}

fn checks(launch: &Launch, client: &Client) {
    let (user, other) = (WORKLOAD_USERS[0], WORKLOAD_USERS[1]);
    let run = |name: &str, script: &str| {
        let outcome = client.run(name, script, &[], false);
        (outcome.ok, outcome.output)
    };
    // Every workload process runs under its own unprivileged uid.
    for (name, id) in [user, other] {
        let (ok, text) = run(name, "/bin/busybox id -u");
        report(&format!("uid {name}"), ok && text == id.to_string(), &text);
    }
    // The second user's scope: a file in its home and a process environment.
    let write = format!(
        "umask 077 && printf {FILE_SECRET} > /home/{}/auth.json",
        other.0
    );
    let (ok, text) = run(other.0, &write);
    report("scope-write", ok, &text);
    let env = [("BYOP_API_KEY", ENV_SECRET)];
    // The held process blocks on a pipe it opened and unlinked, so no pipe stays in the
    // searched trees.
    let hold = format!(
        "/bin/busybox mkfifo /home/{0}/hold && exec 3<>/home/{0}/hold && \
         /bin/busybox rm /home/{0}/hold && echo $$ && exec /bin/busybox cat <&3",
        other.0
    );
    let held = client.run(other.0, &hold, &env, true);
    report(
        "scope-process",
        held.output.parse::<u32>().is_ok(),
        &held.output,
    );
    // `exec` keeps the shell's pid, which it reported.
    let pid = held.output.clone();
    let file = format!("/home/{}/auth.json", other.0);
    let environ = format!("/proc/{pid}/environ");
    // Its own scope reads its secrets.
    let (ok, text) = run(other.0, &format!("/bin/busybox cat {file}"));
    report("own-file", ok && text == FILE_SECRET, "");
    let (ok, text) = run(other.0, &format!("/bin/busybox tr '\\0' '\\n' < {environ}"));
    report("own-env", ok && text.contains(ENV_SECRET), "");
    // The other workload user reads neither.
    for (name, script) in [
        ("other-file", format!("/bin/busybox cat {file}")),
        ("other-env", format!("/bin/busybox cat {environ}")),
        ("other-home", format!("/bin/busybox ls /home/{}", other.0)),
        (
            "envd-socket-dir",
            format!("/bin/busybox ls {}", launcher::ENVD_DIR),
        ),
    ] {
        let (ok, text) = run(user.0, &script);
        report(
            name,
            !ok && text.contains("Permission denied") && !text.contains(FILE_SECRET),
            &text,
        );
    }
    // Neither a workload user nor root in the sandbox reaches the supervisor's secrets: the
    // daughter's files and processes are outside the sandbox.
    let search = format!(
        "/bin/busybox grep -r -l -e {SUPERVISOR_SECRET} /proc/[0-9]*/environ /run /etc /home 2>/dev/null; \
         /bin/busybox ls {KEY_FILE} /etc/gosh-sandbox 2>&1; true"
    );
    for (name, text) in [
        (user.0, run(user.0, &search).1),
        (other.0, run(other.0, &search).1),
        ("root", exec_root(launch, &search)),
    ] {
        report(
            &format!("supervisor-secret {name}"),
            !text.contains(SUPERVISOR_SECRET)
                && !text.contains("/proc/")
                && text.contains("No such file or directory"),
            &text,
        );
    }
    // Signals and traces: the target is alive for its owner (positive control), the other
    // user gets EPERM, and an absent pid gives a distinct error (negative control).
    let (ok, text) = run(other.0, &format!("/bin/busybox kill -0 {pid}"));
    report("own-signal", ok, &text);
    let (ok, text) = run(user.0, &format!("/bin/busybox kill -0 {pid}"));
    report(
        "other-signal",
        !ok && text.contains("Operation not permitted"),
        &text,
    );
    let (ok, text) = run(user.0, "/bin/busybox kill -0 99999");
    report(
        "absent-signal",
        !ok && !text.contains("Operation not permitted") && text.contains("No such process"),
        &text,
    );
    let fds = format!("/bin/busybox ls /proc/{pid}/fd/");
    let (ok, text) = run(other.0, &fds);
    report("own-fds", ok && !text.is_empty(), &text);
    let (ok, text) = run(user.0, &fds);
    report(
        "other-fds",
        !ok && text.contains("Permission denied"),
        &text,
    );
    // The owner's readable scope, searched by content: grep exits 0 on a match, 1 on none and
    // 2 on an error, which never counts as "no match".
    let scope = format!("/home/{} /tmp", other.0);
    let scan = |markers: &[&str]| {
        let patterns: String = markers.iter().map(|m| format!(" -e {m}")).collect();
        let (_, text) = run(
            other.0,
            &format!("/bin/busybox grep -r -l{patterns} {scope}; echo rc=$?"),
        );
        let (found, rc) = text.rsplit_once("rc=").unwrap_or(("", ""));
        (
            rc.trim().to_owned(),
            found.trim().trim_end_matches('|').trim().to_owned(),
        )
    };
    // Positive controls: the scan finds the live secret and a planted copy of it in /tmp.
    let copy = "/tmp/probe-copy";
    let (ok, text) = run(
        other.0,
        &format!("umask 077 && /bin/busybox cp {file} {copy}"),
    );
    report("copy", ok, &text);
    let (rc, found) = scan(&[FILE_SECRET]);
    report(
        "scan-finds",
        rc == "0" && found.contains(&file) && found.contains(copy),
        &found,
    );
    let (ok, text) = run(other.0, &format!("/bin/busybox rm {copy}"));
    report("copy-removed", ok, &text);
    // Rotation: the owner replaces its secret; no copy of the old value remains in its scope
    // and the other user still reads nothing.
    let rotate = format!(
        "umask 077 && printf {ROTATED_SECRET} > {file}.new && /bin/busybox mv {file}.new {file}"
    );
    let (ok, text) = run(other.0, &rotate);
    report("rotate", ok, &text);
    let (ok, text) = run(other.0, &format!("/bin/busybox cat {file}"));
    report("rotated-own", ok && text == ROTATED_SECRET, "");
    let (rc, found) = scan(&[FILE_SECRET]);
    report(
        "rotated-old-gone",
        rc == "1" && found.is_empty(),
        &format!("rc={rc} {found}"),
    );
    let (rc, found) = scan(&[ROTATED_SECRET]);
    report(
        "rotated-new-found",
        rc == "0" && found.contains(&file),
        &found,
    );
    let (ok, text) = run(user.0, &format!("/bin/busybox cat {file}"));
    report(
        "rotated-other",
        !ok && text.contains("Permission denied") && !text.contains(ROTATED_SECRET),
        &text,
    );
    // Delete: the owner removes the secret and no copy of either value remains in its scope.
    let (ok, text) = run(other.0, &format!("/bin/busybox rm {file}"));
    report("delete", ok, &text);
    let (rc, found) = scan(&[ROTATED_SECRET, FILE_SECRET]);
    report(
        "deleted",
        rc == "1" && found.is_empty(),
        &format!("rc={rc} {found}"),
    );
    // The held process ends with the sandbox.
    let _ = std::io::stdout().flush();
}
