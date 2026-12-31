//! One pinned AVM SDK command with a key passed in a file (technical specification §16, item 1): for
//! the call, the key is written to a temporary file on a memory-only filesystem inside the TEE, never
//! on a disk, readable only by the SDK process, and the file is removed right after the call.

use std::{
    fs::{self, File, OpenOptions},
    future::Future,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Output, Stdio},
};

use rand_core::{OsRng, RngCore};
use tokio::process::Command;
use zeroize::Zeroizing;

/// The statfs(2) `f_type` of tmpfs and of ramfs (`linux/magic.h`), the memory-only filesystems.
#[cfg(target_os = "linux")]
const MEMORY_ONLY: [u32; 2] = [0x0102_1994, 0x8584_58f6];

/// Starts `command` with `--key <file>` appended; the returned call gives its output. The file
/// holds `seed`, an ed25519 secret seed, as 64 hex digits, the AVM SDK's key file format. It is created with mode
/// 0600 in `dir`, and the call is refused before anything is written to it unless the file is on a
/// memory-only filesystem. The file is removed when the call ends, however it ends; dropping the
/// call also kills the SDK process. An error of `start` itself means that no SDK process ran.
pub fn start(
    mut command: Command,
    seed: &[u8; 32],
    dir: &Path,
) -> io::Result<impl Future<Output = io::Result<Output>>> {
    let file = KeyFile::create(dir, seed)?;
    command.arg("--key").arg(&file.path).kill_on_drop(true);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = command.spawn()?;
    Ok(async move {
        // A dropped call drops the process, which it kills, before the file.
        let output = child.wait_with_output().await;
        drop(file);
        output
    })
}

/// `start` and its call.
pub async fn run(command: Command, seed: &[u8; 32], dir: &Path) -> io::Result<Output> {
    start(command, seed, dir)?.await
}

/// Removes the key files in `dir` that programs left when they were killed during a call. The file of
/// a running call is locked, or still empty.
pub fn remove_left(dir: &Path) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().into_string().unwrap_or_default();
        let name = hex::decode(name.strip_prefix("key-").unwrap_or_default());
        let written = entry
            .metadata()
            .is_ok_and(|file| file.is_file() && file.len() > 0);
        if written && name.is_ok_and(|name| name.len() == 16) {
            let file = File::open(entry.path());
            if file.is_ok_and(|file| file.try_lock().is_ok()) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// A key file, locked before the key is in it and removed when dropped.
struct KeyFile {
    path: PathBuf,
    file: File,
}

impl KeyFile {
    fn create(dir: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        let mut name = [0; 16];
        OsRng.fill_bytes(&mut name);
        let path = dir.join(format!("key-{}", hex::encode(name)));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path)?;
        let mut key = Self { path, file };
        if !memory_only(&key.file)? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the key file is not on a memory-only filesystem",
            ));
        }
        key.file.lock()?;
        let mut text = Zeroizing::new([0; 64]);
        hex::encode_to_slice(seed, &mut text[..]).map_err(io::Error::other)?;
        key.file.write_all(&text[..])?;
        Ok(key)
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Whether the open `file` is on tmpfs or ramfs, which only Linux has: every other system refuses
/// the call before the key is written.
#[cfg(not(target_os = "linux"))]
fn memory_only(_: &File) -> io::Result<bool> {
    Ok(false)
}

/// Whether the open `file` is on tmpfs or ramfs.
#[cfg(target_os = "linux")]
fn memory_only(file: &File) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    // SAFETY: an all-zero `statfs` is a valid value of this plain C struct.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor stays open during the call and fstatfs(2) writes only into `stat`.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // `f_type` is signed with glibc and unsigned with musl; i128 holds both.
    let kind = i128::from(stat.f_type);
    Ok(MEMORY_ONLY
        .into_iter()
        .any(|memory| kind == i128::from(memory)))
}
