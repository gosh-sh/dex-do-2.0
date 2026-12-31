//! The key file of `tee_seller::sdk_key_file::run` (technical specification §16, item 1): its mode, owner,
//! filesystem and contents, its removal on every way a call ends, the refusal of a directory on a disk
//! and the key's absence from logs and errors. A shell script stands in for the AVM SDK; `/dev/shm` is
//! the memory-only filesystem and the tests' target directory the disk.

use std::{
    ffi::{CString, OsStr},
    fs,
    io::{self, Read, Write},
    os::{
        fd::FromRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use tokio::process::Command;
use zeroize::Zeroizing;

/// The test seed a0 a1 … bf, whose hex digits are easy to find.
static SEED: [u8; 32] = {
    let mut seed = [0; 32];
    let mut byte = 0;
    while byte < 32 {
        seed[byte] = 0xa0 + byte as u8;
        byte += 1;
    }
    seed
};
const SEED_HEX: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";

/// The stand-in for the AVM SDK; its last argument is the key file. `report <file>` writes its
/// arguments and what it sees of the key file, `fail` exits with status 7, `echo` prints the key on
/// stdout and stderr, and `block <ready> <hold> <marker>` writes its PID to the file `ready`, waits
/// on the FIFO `hold` and then writes the file `marker`. `watch <ready> <marker>` writes its PID to
/// `ready` and, once the key file is gone, the file `marker`.
const FAKE_SDK: &str = r#"for key; do :; done
case $1 in
report) { printf '%s\n' "$@"; stat -c '%a %u %F' "$key"; stat -f -c %T "$key"; cat "$key"; } >"$2" ;;
fail) exit 7 ;;
echo) cat "$key"; cat "$key" >&2 ;;
block) echo $$ >"$2"; read -r line <"$3"; : >"$4" ;;
watch) echo $$ >"$2"; while [ -e "$key" ]; do :; done; : >"$3" ;;
esac
"#;

/// A new directory of this test, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    /// On the memory-only filesystem `/dev/shm`.
    fn memory() -> Self {
        let dir = Self::new(Path::new("/dev/shm"));
        assert_eq!(filesystem(&dir.0), "tmpfs");
        dir
    }

    /// On a disk, under the tests' target directory; it holds the fake SDK.
    fn disk() -> Self {
        let dir = Self::new(Path::new(env!("CARGO_TARGET_TMPDIR")));
        fs::write(dir.0.join("sdk"), FAKE_SDK).unwrap();
        dir
    }

    fn new(base: &Path) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "tee-sdk-key-file-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = base.join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn entries(&self) -> Vec<PathBuf> {
        let entries = fs::read_dir(&self.0).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    }

    /// The key files that `run` left here.
    fn key_files(&self) -> Vec<PathBuf> {
        let mut entries = self.entries();
        entries.retain(|path| {
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("key-")
        });
        entries
    }

    fn fifo(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(made.unwrap().success());
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The type of the filesystem that holds `path`, as stat(1) names it.
fn filesystem(path: &Path) -> String {
    let output = std::process::Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

/// An inotify(7) descriptor that reads nothing until a file in `dir` is written to.
fn watch_writes(dir: &Path) -> fs::File {
    let path = CString::new(dir.as_os_str().as_bytes()).unwrap();
    // SAFETY: inotify_init1 takes no pointer, inotify_add_watch reads only the NUL-terminated `path`,
    // and the new descriptor is owned by the returned file alone.
    unsafe {
        let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
        assert!(fd >= 0 && libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_MODIFY) >= 0);
        fs::File::from_raw_fd(fd)
    }
}

/// The fake SDK of `disk` with these arguments. `/bin/sh` runs it, so that no test executes a file
/// that another test's child may still hold open for writing.
fn sdk<I: IntoIterator<Item = S>, S: AsRef<OsStr>>(disk: &Dir, args: I) -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg(disk.0.join("sdk")).args(args);
    command
}

/// Whether `text` holds the seed, as hex digits in either case or as bytes.
fn leaks(text: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(text).to_lowercase();
    lower.contains(SEED_HEX) || text.windows(SEED.len()).any(|window| window == SEED)
}

/// The blocking fake SDK, with its files `ready`, `hold` and `marker` in `disk`.
fn blocking_sdk(disk: &Dir) -> Command {
    let hold = disk.fifo("hold");
    let (ready, marker) = (disk.0.join("ready"), disk.0.join("marker"));
    let args = [
        OsStr::new("block"),
        ready.as_os_str(),
        hold.as_os_str(),
        marker.as_os_str(),
    ];
    sdk(disk, args)
}

/// Waits until the blocking fake SDK of `disk` runs, while the task `call` has not ended, and
/// returns its PID.
async fn started<T>(disk: &Dir, call: &tokio::task::JoinHandle<T>) -> u32 {
    let ready = disk.0.join("ready");
    loop {
        if let Some(pid) = fs::read_to_string(&ready).ok().and_then(|text| {
            let pid = text.strip_suffix('\n')?;
            pid.parse().ok()
        }) {
            return pid;
        }
        assert!(!call.is_finished(), "the call ended before the SDK ran");
        tokio::task::yield_now().await;
    }
}

/// Asserts that the blocking fake SDK `pid` of `disk` was killed: released from its FIFO, a living
/// one writes its marker before it ends.
async fn assert_killed(disk: &Dir, pid: u32) {
    // Opened for reading too, so that the open does not wait for a reader.
    let mut hold = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(disk.0.join("hold"))
        .unwrap();
    hold.write_all(b"\n").unwrap();
    while let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if stat
            .rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z'))
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(!disk.0.join("marker").exists(), "the SDK outlived the call");
}

#[tokio::test]
async fn passes_the_seed_in_a_private_file_on_the_memory_filesystem() {
    let (memory, disk) = (Dir::memory(), Dir::disk());
    let report = disk.0.join("report");
    let command = sdk(&disk, ["report".as_ref(), report.as_os_str()]);
    let output = tee_seller::sdk_key_file::run(command, &SEED, &memory.0)
        .await
        .unwrap();
    assert!(output.status.success());
    let report_text = fs::read_to_string(&report).unwrap();
    let (head, key) = report_text.split_once("tmpfs\n").unwrap();
    // The SDK's key file format: the seed as exactly 64 hex digits.
    assert_eq!(key, SEED_HEX);
    let lines: Vec<&str> = head.lines().collect();
    assert_eq!(&lines[..3], ["report", report.to_str().unwrap(), "--key"]);
    let file = Path::new(lines[3]);
    assert_eq!(file.parent(), Some(memory.0.as_path()));
    let uid = fs::metadata(&memory.0).unwrap().uid();
    assert_eq!(lines[4], format!("600 {uid} regular file"));
    assert_eq!(lines.len(), 5);
    assert!(!file.exists());
    assert!(memory.entries().is_empty());
}

#[tokio::test]
async fn removes_the_file_after_a_failed_call() {
    let (memory, disk) = (Dir::memory(), Dir::disk());
    let output = tee_seller::sdk_key_file::run(sdk(&disk, ["fail"]), &SEED, &memory.0).await;
    assert_eq!(output.unwrap().status.code(), Some(7));
    assert!(memory.entries().is_empty());
}

#[tokio::test]
async fn removes_the_file_when_the_sdk_does_not_start() {
    let (memory, disk) = (Dir::memory(), Dir::disk());
    let command = Command::new(disk.0.join("missing"));
    let error = tee_seller::sdk_key_file::run(command, &SEED, &memory.0)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    assert!(!leaks(format!("{error} {error:?}").as_bytes()));
    assert!(memory.entries().is_empty());
}

#[tokio::test]
async fn refuses_a_directory_on_a_disk() {
    let disk = Dir::disk();
    let kind = filesystem(&disk.0);
    assert!(
        kind != "tmpfs" && kind != "ramfs",
        "the disk directory is on {kind}"
    );
    let report = disk.0.join("report");
    let command = sdk(&disk, ["report".as_ref(), report.as_os_str()]);
    let mut writes = watch_writes(&disk.0);
    let error = tee_seller::sdk_key_file::run(command, &SEED, &disk.0)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
    assert!(!leaks(format!("{error} {error:?}").as_bytes()));
    let written = writes.read(&mut [0; 4096]).map_err(|error| error.kind());
    assert_eq!(
        written,
        Err(io::ErrorKind::WouldBlock),
        "a file on the disk was written"
    );
    assert!(!report.exists(), "the SDK ran");
    assert!(disk.key_files().is_empty());
}

#[tokio::test]
async fn removes_the_file_and_ends_the_sdk_when_the_call_is_dropped() {
    let (memory, disk) = (Dir::memory(), Dir::disk());
    let command = blocking_sdk(&disk);
    let path = memory.0.clone();
    let call =
        tokio::spawn(async move { tee_seller::sdk_key_file::run(command, &SEED, &path).await });
    let pid = started(&disk, &call).await;
    assert_eq!(memory.key_files().len(), 1);
    // A caller that stops waiting, as on a timeout, drops the call.
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    assert!(memory.entries().is_empty());
    assert_killed(&disk, pid).await;
}

#[tokio::test]
async fn removes_the_file_and_ends_the_sdk_when_the_caller_panics() {
    let (memory, disk) = (Dir::memory(), Dir::disk());
    let command = blocking_sdk(&disk);
    let path = memory.0.clone();
    let (panic, panicked) = tokio::sync::oneshot::channel::<()>();
    let caller = tokio::spawn(async move {
        tokio::select! {
            _ = tee_seller::sdk_key_file::run(command, &SEED, &path) => unreachable!("the fake SDK returned"),
            _ = panicked => panic!("the caller panics during the call"),
        }
    });
    let pid = started(&disk, &caller).await;
    assert_eq!(memory.key_files().len(), 1);
    panic.send(()).unwrap();
    assert!(caller.await.unwrap_err().is_panic());
    assert!(memory.entries().is_empty());
    assert_killed(&disk, pid).await;
}

/// A program that is killed during a call leaves its key file, which goes once nothing holds it. The
/// file of a running call stays, and so does an empty one, whose call has not locked it yet.
#[tokio::test]
async fn removes_the_file_of_a_killed_program_only() {
    use tee_seller::sdk_key_file::remove_left;
    let (memory, disk) = (Dir::memory(), Dir::disk());
    let mut program = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "killed_probe"])
        .env("TEE_SDK_KEY_FILE_KILLED_PROBE", &memory.0)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let written = |path: &PathBuf| fs::metadata(path).unwrap().len() == 64;
    while !memory.key_files().iter().any(written) {
        assert!(program.try_wait().unwrap().is_none(), "the program ended");
        tokio::task::yield_now().await;
    }
    let killed = memory.key_files();
    remove_left(&memory.0);
    assert_eq!(memory.key_files(), killed);
    program.kill().unwrap();
    program.wait().unwrap();
    assert_eq!(memory.key_files(), killed);

    let command = blocking_sdk(&disk);
    let path = memory.0.clone();
    let call =
        tokio::spawn(async move { tee_seller::sdk_key_file::run(command, &SEED, &path).await });
    started(&disk, &call).await;
    let new = memory.0.join(format!("key-{}", "0".repeat(32)));
    fs::write(&new, "").unwrap();
    let other = memory.0.join("key-of-another-program");
    fs::write(&other, SEED_HEX).unwrap();
    remove_left(&memory.0);
    let left = memory.key_files();
    assert_eq!(left.len(), 3, "{left:?}");
    assert!(left.contains(&new) && left.contains(&other) && !left.contains(&killed[0]));
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
}

/// Run alone by `removes_the_file_of_a_killed_program_only`, which kills it during its call; it ends
/// with that test too. In any other run it returns at once.
#[tokio::test]
async fn killed_probe() {
    let Some(memory) = std::env::var_os("TEE_SDK_KEY_FILE_KILLED_PROBE") else {
        return;
    };
    let call = tee_seller::sdk_key_file::start(Command::new("true"), &SEED, Path::new(&memory));
    let _call = call.unwrap();
    io::stdin().read_to_end(&mut Vec::new()).unwrap();
}

#[test]
fn keeps_the_key_out_of_the_logs() {
    let probe = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "logs_probe", "--nocapture", "--test-threads=1"])
        .env("TEE_SDK_KEY_FILE_LOGS_PROBE", "1")
        .output()
        .unwrap();
    let logs = [probe.stdout, probe.stderr].concat();
    assert!(probe.status.success(), "the probe failed");
    assert!(
        String::from_utf8_lossy(&logs).contains("1 passed"),
        "the probe did not run"
    );
    assert!(!leaks(&logs), "the key reached the logs");
}

/// Run alone by `keeps_the_key_out_of_the_logs`, which reads its stdout and stderr, the program's
/// logs (§16, item 2); in any other run it returns at once. The fake SDK prints the key, which the
/// call captures. The errors a call returns are checked where they occur.
#[tokio::test]
async fn logs_probe() {
    if std::env::var_os("TEE_SDK_KEY_FILE_LOGS_PROBE").is_none() {
        return;
    }
    let (memory, disk) = (Dir::memory(), Dir::disk());
    let output = tee_seller::sdk_key_file::run(sdk(&disk, ["echo"]), &SEED, &memory.0)
        .await
        .unwrap();
    assert!(output.stdout == SEED_HEX.as_bytes() && output.stderr == SEED_HEX.as_bytes());
}

/// The real-network use: `network-call` with `--key` on the key file. The JSON file that
/// `TEE_SDK_KEY_FILE_NETWORK_CALL` names holds `sdk`, the pinned `avm-local-stand`, `seed`, a file
/// with the destination owner's seed as 64 hex digits, and `args`, the `network-call` arguments
/// without `--key`. Disabled until a real AVM network exists (owner rule of 2026-11-23).
#[tokio::test]
#[ignore = "requires a real AVM network node; set TEE_SDK_KEY_FILE_NETWORK_CALL"]
async fn network_call_with_the_key_file() {
    let config = fs::read(std::env::var_os("TEE_SDK_KEY_FILE_NETWORK_CALL").unwrap()).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&config).unwrap();
    let text = Zeroizing::new(fs::read(config["seed"].as_str().unwrap()).unwrap());
    let mut seed = Zeroizing::new([0; 32]);
    hex::decode_to_slice(text.trim_ascii(), &mut seed[..]).unwrap();
    let mut command = Command::new(config["sdk"].as_str().unwrap());
    let args = config["args"].as_array().unwrap();
    command.args(args.iter().map(|arg| arg.as_str().unwrap()));
    let memory = Dir::memory();
    let output = tee_seller::sdk_key_file::run(command, &seed, &memory.0)
        .await
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    // The SDK exits with status 0 only for `consumed` (SDK cli-reference.md, "Network client").
    assert!(output.status.success(), "{result}");
    assert_eq!(result["outcome"]["status"], "consumed");
    assert!(memory.entries().is_empty());
}

/// T §16, item 1: "If the program abandons a call while the SDK process still runs, it kills that
/// process before it removes the file": an SDK process that watches its key file never lives to
/// see it gone.
#[tokio::test]
async fn an_abandoned_sdk_process_is_dead_before_its_key_file_is_removed() {
    for _ in 0..200 {
        let (memory, disk) = (Dir::memory(), Dir::disk());
        let (ready, marker) = (disk.0.join("ready"), disk.0.join("marker"));
        let args = [OsStr::new("watch"), ready.as_os_str(), marker.as_os_str()];
        let command = sdk(&disk, args);
        let path = memory.0.clone();
        let call =
            tokio::spawn(async move { tee_seller::sdk_key_file::run(command, &SEED, &path).await });
        let pid = started(&disk, &call).await;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert!(memory.entries().is_empty());
        // Until the process is a zombie or reaped it could still write its marker.
        while fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| !stat.contains(") Z"))
        {
            tokio::task::yield_now().await;
        }
        assert!(!marker.exists(), "the SDK saw its key file removed");
    }
}
