//! GOSH Sandbox §1 "Separate users": the standard Linux permissions that separate the
//! fixed workload users of one lease (`launcher::WORKLOAD_USERS`), keep envd's socket out
//! of their reach and stop a file operation for one user from following that user's link
//! into another user's home. They change to the workload uids, so they need root and are run
//! explicitly (`cargo test -p sandbox-supervisor --test isolation -- --ignored` as root).
//! They run on the host kernel: they prove the Linux semantics of the chosen primitives,
//! not gVisor's implementation of them, which only a run of the measured daughter proves.

use sandbox_supervisor::launcher;
use std::{
    fs::Permissions,
    os::unix::{
        fs::{chown, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::Path,
    process::{Command, Output, Stdio},
};

#[path = "isolation/concurrent.rs"]
mod concurrent;

/// `argv` as the workload user `uid` (its own group, no supplementary groups) with an
/// empty environment.
fn as_user(uid: u32, argv: &[&str]) -> Output {
    Command::new(argv[0])
        .args(&argv[1..])
        .uid(uid)
        .gid(uid)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn denied(output: &Output) -> bool {
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("Permission denied")
}

/// A test directory every user can search, as the lease workspace root is (mode 0755).
fn searchable() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
    dir
}

/// A home like the launcher's: owned by `uid`, mode 0700.
fn home(root: &Path, uid: u32) -> std::path::PathBuf {
    let home = root.join(uid.to_string());
    std::fs::create_dir(&home).unwrap();
    chown(&home, Some(uid), Some(uid)).unwrap();
    std::fs::set_permissions(&home, Permissions::from_mode(0o700)).unwrap();
    home
}

#[test]
#[ignore = "needs root: run as root with --ignored"]
fn a_workload_user_cannot_read_another_users_credentials_or_environment() {
    let (a, b) = (launcher::WORKLOAD_USERS[0].1, launcher::WORKLOAD_USERS[1].1);
    let root = searchable();
    let home_b = home(root.path(), b);
    // B's subscription credentials, written as an official client writes them.
    let credentials = home_b.join("auth.json");
    let written = as_user(
        b,
        &[
            "/bin/sh",
            "-c",
            &format!(
                "umask 077 && printf secret-token > {}",
                credentials.display()
            ),
        ],
    );
    assert!(written.status.success(), "{written:?}");
    let path = credentials.display().to_string();
    // The owner reads them; another workload user can neither read them nor plant B's
    // shell profile.
    assert_eq!(as_user(b, &["/bin/cat", &path]).stdout, b"secret-token");
    assert!(denied(&as_user(a, &["/bin/cat", &path])));
    let profile = format!("echo x > {}/.profile", home_b.display());
    assert!(denied(&as_user(a, &["/bin/sh", "-c", &profile])));
    // A secret in B's process environment, as `commands.run` envs pass it.
    let mut process = Command::new("/bin/cat")
        .uid(b)
        .gid(b)
        .env_clear()
        .env("BYOP_API_KEY", "secret-env")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let environ = format!("/proc/{}/environ", process.id());
    let own = as_user(b, &["/bin/cat", &environ]);
    assert!(String::from_utf8_lossy(&own.stdout).contains("BYOP_API_KEY=secret-env"));
    assert!(denied(&as_user(a, &["/bin/cat", &environ])));
    drop(process.stdin.take());
    process.wait().unwrap();
}

#[test]
#[ignore = "needs root: run as root with --ignored"]
fn no_workload_user_reaches_the_envd_socket() {
    let root = searchable();
    let dir = root.path().join("envd");
    launcher::envd_dir(&dir, 0, 0).unwrap();
    let socket = dir.join("envd.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    // The supervisor (root) connects.
    UnixStream::connect(&socket).unwrap();
    let path = socket.display().to_string();
    for (name, uid) in launcher::WORKLOAD_USERS {
        // Resolving the socket's path fails at the root-only directory with EACCES, as a
        // connect(2) by that user does.
        assert!(denied(&as_user(uid, &["/bin/cat", &path])), "{name}");
    }
    // Control: in a searchable directory the same user reaches a socket (opening a socket
    // is ENXIO, not EACCES).
    let open = root.path().join("open.sock");
    let _open = UnixListener::bind(&open).unwrap();
    std::fs::set_permissions(&open, Permissions::from_mode(0o777)).unwrap();
    let control = as_user(
        launcher::WORKLOAD_USERS[0].1,
        &["/bin/cat", &open.display().to_string()],
    );
    assert!(!control.status.success());
    assert!(!denied(&control), "{control:?}");
}

/// GOSH Sandbox §1 "Separate users": a workload user A plants a link in its own home to
/// B's file, then the customer writes and reads that path as A. A's own envd does that as
/// A (the gateway's file route), so the kernel refuses both and B's file stays B's. The
/// control is the root envd's `/files` write (open with truncation, then chown to the
/// selected user), which follows the link, overwrites B's file and hands it to A.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn a_link_planted_by_one_user_never_lets_its_file_operations_reach_another_users_file() {
    use std::os::unix::fs::{fchown, MetadataExt};
    let (a, b) = (launcher::WORKLOAD_USERS[0].1, launcher::WORKLOAD_USERS[1].1);
    let root = searchable();
    let (home_a, home_b) = (home(root.path(), a), home(root.path(), b));
    let secret = home_b.join("auth.json");
    let written = as_user(
        b,
        &[
            "/bin/sh",
            "-c",
            &format!("umask 077 && printf secret-token > {}", secret.display()),
        ],
    );
    assert!(written.status.success(), "{written:?}");
    let link = home_a.join("upload.txt");
    let (secret_path, link_path) = (secret.display().to_string(), link.display().to_string());
    let planted = as_user(a, &["/bin/ln", "-s", &secret_path, &link_path]);
    assert!(planted.status.success(), "{planted:?}");
    // As A: neither the write nor the read reaches B's file.
    let write = format!("printf customer-data > {link_path}");
    assert!(denied(&as_user(a, &["/bin/sh", "-c", &write])));
    assert!(denied(&as_user(a, &["/bin/cat", &link_path])));
    let meta = std::fs::metadata(&secret).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (b, b));
    assert_eq!(std::fs::read(&secret).unwrap(), b"secret-token");
    // Control, as root: the same write overwrites B's file and gives it to A.
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&link)
        .unwrap();
    fchown(&file, Some(a), Some(a)).unwrap();
    drop(file);
    let meta = std::fs::metadata(&secret).unwrap();
    assert_eq!((meta.uid(), meta.gid(), meta.len()), (a, a, 0));
}
