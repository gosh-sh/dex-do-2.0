//! The programs that init starts, in a root directory of their own. The change of the root directory
//! and of the user needs root.

use super::{supervise, ToolRecord};
use std::{
    fs::{self, File, Permissions},
    io::{BufRead, BufReader},
    os::{
        fd::FromRawFd,
        unix::{fs::PermissionsExt, net::UnixListener},
    },
    path::Path,
    process::Command,
};

const TOOLS: [&str; 2] = ["alpha", "beta"];

/// The numbers of the open files of the process `pid`.
fn open_files(pid: &str) -> Vec<u32> {
    // A successful exec precedes the loader opening and closing its own
    // files. Inspect the sleeping tool, with every inherited file still open.
    let status = format!("/proc/{pid}/status");
    loop {
        let state = fs::read_to_string(&status).unwrap();
        let state = state
            .lines()
            .find(|line| line.starts_with("State:"))
            .unwrap();
        if state.contains("(sleeping)") {
            break;
        }
        assert!(
            state.contains("(running)") || state.contains("(disk sleep)"),
            "{state}"
        );
        std::thread::yield_now();
    }
    let entries = fs::read_dir(format!("/proc/{pid}/fd")).unwrap();
    let number = |entry: std::io::Result<fs::DirEntry>| entry.unwrap().file_name();
    let mut numbers: Vec<u32> = entries
        .map(|entry| number(entry).to_str().unwrap().parse().unwrap())
        .collect();
    numbers.sort();
    numbers
}

/// T §3: a tool gets nothing from init but its standard input, output and error. The second tool
/// starts while init waits with its signal descriptor and its watch of the socket's directory.
#[test]
#[ignore = "needs root"]
fn a_started_tool_has_only_its_standard_files() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let copy = |from: &str| {
        let to = root.join(from.trim_start_matches('/'));
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(from, to).unwrap();
    };
    for program in ["/bin/sh", "/bin/sleep"] {
        copy(program);
        let libraries = Command::new("ldd").arg(program).output().unwrap();
        let libraries = String::from_utf8(libraries.stdout).unwrap();
        let paths = libraries.split_whitespace();
        paths.filter(|word| word.starts_with('/')).for_each(copy);
    }
    fs::write(root.join("tee-miner"), "#!/bin/sh\nexec /bin/sleep 1000\n").unwrap();
    fs::set_permissions(root.join("tee-miner"), Permissions::from_mode(0o755)).unwrap();
    fs::create_dir(root.join("dev")).unwrap();
    fs::write(root.join("dev/null"), "").unwrap();
    fs::set_permissions(root, Permissions::from_mode(0o755)).unwrap();
    let mut sockets = Vec::new();
    for tool in TOOLS {
        let socket = root.join(format!("run/miner/{tool}/miner.sock"));
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        sockets.push(UnixListener::bind(&socket).unwrap());
        fs::set_permissions(&socket, Permissions::from_mode(0o666)).unwrap();
    }
    let tools = TOOLS.map(|id| ToolRecord {
        id: id.to_owned(),
        argv: Some(vec!["/bin/sleep".to_owned(), "1000".to_owned()]),
    });
    let mut pipe = [0; 2];
    // SAFETY: the new process has one thread, which leaves only through `_exit`; like process 1 it
    // starts without any open file but the standard ones.
    let init = unsafe {
        assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
        let init = libc::fork();
        if init == 0 {
            libc::dup2(pipe[1], 1);
            libc::dup2(pipe[1], 2);
            libc::close_range(3, u32::MAX, 0);
            let changed = std::os::unix::fs::chroot(root)
                .and_then(|()| std::env::set_current_dir(Path::new("/")));
            let ended = changed.is_ok() && supervise(&tools, None, false).is_ok();
            libc::_exit(i32::from(!ended));
        }
        libc::close(pipe[1]);
        init
    };
    assert!(init > 0);
    // SAFETY: the read end of the pipe has no other owner.
    let output = BufReader::new(unsafe { File::from_raw_fd(pipe[0]) });
    // Init reports each tool exit on the same pipe during shutdown.
    let mut lines = output.lines().map(|line| line.unwrap());
    let mut started = Vec::new();
    for line in lines.by_ref() {
        if let Some((tool, pid)) = line.split_once(" started pid=") {
            if TOOLS.iter().any(|id| tool.ends_with(id)) {
                started.push(open_files(pid));
            }
        }
        if started.len() == TOOLS.len() {
            break;
        }
    }
    let mut status = 0;
    // SAFETY: `init` is the child of this process that was not waited for.
    unsafe {
        libc::kill(init, libc::SIGTERM);
        libc::waitpid(init, &mut status, 0);
    }
    assert_eq!(status, 0);
    assert_eq!(started, [[0, 1, 2]; 2]);
}
