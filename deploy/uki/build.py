#!/usr/bin/env python3
"""Build the provider-launched SNP UKI from authenticated, pinned local inputs."""
import argparse
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tomllib
import urllib.request

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
TARGET = "x86_64-unknown-linux-musl"
# Host programs that compile, authenticate or unpack the image inputs; release.json records each one's
# SHA-256 and version.
BUILD_TOOLS = ["gcc", "ld", "rustc", "cargo", "python3", "zstd", "gpgv", "dpkg-deb", "make", "objcopy"]
# Technical section 8.1, "Test builds": the text that the miner and the Sandbox supervisor of a test build,
# and only of one, print at their start.
TEST_BUILD_MARKER = b"TEST BUILD - NOT A RELEASE"
# `tee_seller::stand::STARTUP_REFUSED`: only a binary that links the seller's stand wiring
# (`test-certificates`) holds it.
STAND_MARKER = b"seller stand startup refused"
# Technical section 3.5: the seller program's network inputs, `network.json` and the files that the seller
# program reads with it (`tee_seller::network::Start::read`), in its image directory `/etc/tee-miner/seller`.
SELLER_NETWORK = {"network.json": 0o644, "avm-local-stand": 0o755, "wasmtime-profile": 0o644, "wallet.acab": 0o644,
                  "book.wasm": 0o644, "book.acab": 0o644, "book.descriptor": 0o644, "verifier.wasm": 0o644}
# GOSH Sandbox section 3: the further inputs of the seller program of a sandbox parent, all or none. The
# miner reads the NetworkRelease too, so it stands beside the seller's directory, in `/etc/tee-miner`.
SELLER_SANDBOX = {"sandbox.json": 0o644, "network-release.json": 0o644, "wallet.wasm": 0o644,
                  "wallet.descriptor": 0o644}
# GOSH Sandbox Security Protocol: a daughter image holds the measured supervisor, runsc, the
# workload rootfs and the enforcement artifact at the fixed paths of `sandbox_supervisor::image`
# and `launcher::RUNSC`; its chain reading's network inputs (`image::NETWORK`) are the seller
# program's plus the wallet code and descriptor (`tee_seller::network::Start::read`).
DAUGHTER_NETWORK = {**SELLER_NETWORK, "wallet.wasm": 0o644, "wallet.descriptor": 0o644}


def nitro_network_files(names):
    # K4: release openings for the fixed Nitro verifier, authenticated by selected CodeHash.
    return {name: 0o644 for name in names if name == "nitro-verifier.wasm" or
            (name.startswith("nitro-verifier-") and name.endswith(".wasm") and
             name[15:-5].isascii() and name[15:-5].isdigit())}

# The local stand of the pinned SDK bundle, which the market stand runs.
# This exact executable needs the glibc loader and libc already included for ip/nft,
# plus libgcc_s. Other daughter executables still go through the static ELF check.
SDK_STAND_SHA256 = json.loads((REPO / "contracts/avm-sdk.json").read_text())["files_sha256"]["bin/avm-local-stand"]
SUPERVISOR = "usr/bin/sandbox-supervisor"
# GOSH Sandbox §5 "Customer BYOP": the launcher's `ip` and `nft` (`sandbox_supervisor::launcher`),
# every library they load and the loader their ELF names, from the pinned packages: image path,
# path in the extracted packages and mode.
GNU_LIB = "usr/lib/x86_64-linux-gnu"
DAUGHTER_EGRESS = {
    "usr/sbin/ip": ("bin/ip", 0o755),
    "usr/sbin/nft": ("usr/sbin/nft", 0o755),
    "lib64/ld-linux-x86-64.so.2": (f"{GNU_LIB}/ld-linux-x86-64.so.2", 0o755),
    **{f"{GNU_LIB}/{name}": (f"{GNU_LIB}/{name}", 0o644) for name in [
        "libbpf.so.1", "libbsd.so.0", "libc.so.6", "libcap.so.2", "libedit.so.2", "libelf.so.1", "libgmp.so.10",
        "libjansson.so.4", "libmd.so.0", "libmnl.so.0", "libnftables.so.1", "libnftnl.so.11", "libtinfo.so.6",
        "libxtables.so.12", "libz.so.1", "libzstd.so.1"]},
}
KERNEL = "6.8.0-147-generic"
CMDLINE = "console=ttyS0 panic=10"
KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
# The SNP live qualification's remote load route (technical section 18 item 8), never in a release: the
# measured tool `ssh` is the pinned dropbear built here, which logs in only its own user `qual` with the
# measured authorized key and runs each command with the pinned static bash and busybox applets. /run is
# the only writable directory and is mounted noexec, so the test-market seller and miner of
# bench/seller_run.sh are measured files under /bench. Dropbear writes a fresh host key on first use.
SSH_INPUTS = {"authorized_keys": 0o644, "test-seller": 0o755, "test-miner": 0o755}
SSH_PORT = "2222"
SSH_HOST_KEY = "/run/ssh-host-ed25519"
SSH_APPLETS = "/run/ssh-bin"
# Dropbear built without syslog and password login logs to stderr and has no -E or -s option.
SSH_ARGV = ["/tools/ssh", "-F", "-R", "-p", SSH_PORT, "-c",
            f"/bin/busybox mkdir -p {SSH_APPLETS} && /bin/busybox --install -s {SSH_APPLETS} 2>/dev/null; "
            'exec /bin/bash -c "$SSH_ORIGINAL_COMMAND"']
SSH_OPTIONS = f"""#define DROPBEAR_SVR_PASSWORD_AUTH 0
#define DROPBEAR_RSA 0
#define DROPBEAR_DSS 0
#define DROPBEAR_ECDSA 0
#define DROPBEAR_ED25519 1
#define ED25519_PRIV_FILENAME "{SSH_HOST_KEY}"
#define DEFAULT_PATH "{SSH_APPLETS}:/bin"
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def run(command, **kwargs):
    return subprocess.run([str(part) for part in command], check=True, **kwargs)


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def download_inputs(destination):
    """Each download directory is new; no apt install/update or host mutation."""
    destination.mkdir(parents=True, exist_ok=False)
    pins = json.loads((HERE / "packages.json").read_bytes())
    urls = {}
    for meta in pins["metadata"]:
        base = meta["archive"] + "/dists/" + meta["suite"]
        urls[meta["inrelease"]] = (base + "/InRelease", meta["inrelease_sha256"])
        urls[meta["packages"]] = (base + "/" + meta["component"] + "/binary-amd64/by-hash/SHA256/" + meta["packages_sha256"], meta["packages_sha256"])
    for package in pins["packages"].values():
        archive = pins["metadata"][package["metadata"]]["archive"]
        urls[Path(package["filename"]).name] = (archive + "/" + package["filename"], package["sha256"])
    urls[pins["runsc"]["archive"]] = (pins["runsc"]["url"], pins["runsc"]["archive_sha256"])
    urls[pins["dropbear"]["archive"]] = (pins["dropbear"]["url"], pins["dropbear"]["archive_sha256"])
    for name, (url, expected) in urls.items():
        # archive.ubuntu.com answers 403 to urllib's default User-Agent.
        request = urllib.request.Request(url, headers={"User-Agent": "uki-build"})
        with urllib.request.urlopen(request) as response:
            data = response.read()
        require(sha256(data) == expected, f"download SHA-256 mismatch: {name}")
        (destination / name).write_bytes(data)


def authenticated_packages(directory, output):
    pins = json.loads((HERE / "packages.json").read_bytes())
    require(sha256(KEYRING.read_bytes()) == pins["archive_keyring_sha256"], "Ubuntu archive keyring differs from pinned trust anchor")
    home = output / "gnupg"
    home.mkdir(mode=0o700)
    releases, indexes = {}, []
    for meta in pins["metadata"]:
        signed = directory / meta["inrelease"]
        require(sha256(signed.read_bytes()) == meta["inrelease_sha256"], "pinned InRelease mismatch")
        if meta["suite"] not in releases:
            release = output / (meta["suite"] + "-Release")
            run(["gpgv", "--homedir", home, "--keyring", KEYRING, "--output", release, signed])
            releases[meta["suite"]] = release.read_text()
        name = meta["component"] + "/binary-amd64/Packages.xz"
        sums = {}
        for line in releases[meta["suite"]].split("SHA256:\n", 1)[1].splitlines():
            if not line.startswith(" "):
                break
            digest, size, entry = line.split()
            sums[entry] = digest
        compressed = (directory / meta["packages"]).read_bytes()
        require(sha256(compressed) == meta["packages_sha256"] == sums[name], "Packages SHA-256 is not authenticated by InRelease")
        indexes.append(lzma.decompress(compressed).decode())
    for name, package in pins["packages"].items():
        stanzas = indexes[package["metadata"]].split("\n\n")
        candidates = [block for block in stanzas if block.startswith(f"Package: {name}\n")]
        require(len(candidates) == 1, f"missing/duplicate signed package: {name}")
        fields = dict(line.split(": ", 1) for line in candidates[0].splitlines() if ": " in line and not line.startswith(" "))
        for field in ["Version", "Filename", "SHA256"]:
            require(fields[field] == package[field.lower()], f"signed package {field} differs: {name}")
        path = directory / Path(package["filename"]).name
        require(sha256(path.read_bytes()) == package["sha256"], f"package SHA-256 mismatch: {name}")
    return pins


def checked_static_elf(data, test_certificates=False, markers_allowed=False):
    require(data[:6] == b"\x7fELF\x02\x01" and len(data) >= 64, "expected ELF64 little endian")
    require(struct.unpack_from("<H", data, 18)[0] == 62, "expected x86_64 ELF")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(size >= 56 and offset + size * count <= len(data), "invalid ELF program headers")
    for i in range(count):
        header = offset + i * size
        kind = struct.unpack_from("<I", data, header)[0]
        require(kind != 3, "ELF must not request a dynamic interpreter")
        if kind == 2:
            start = struct.unpack_from("<Q", data, header + 8)[0]
            length = struct.unpack_from("<Q", data, header + 32)[0]
            require(length % 16 == 0 and start + length <= len(data), "invalid ELF dynamic table")
            # Static PIE uses PT_DYNAMIC for its own relocations. DT_NEEDED
            # would introduce an external runtime dependency.
            for entry in range(start, start + length, 16):
                tag = struct.unpack_from("<q", data, entry)[0]
                require(tag != 1, "ELF must not need a dynamic library")
                if tag == 0:
                    break
            else:
                raise ValueError("unterminated ELF dynamic table")
    markers = [b"TEE_MINER_BENCH_", b"LOCAL_BENCH_KEY", b"LOCAL DUMMY ATTESTATION"]
    for marker in [] if markers_allowed else markers if test_certificates else markers + [TEST_BUILD_MARKER]:
        require(marker not in data, "test-only marker found in production ELF")


def _parse_tools(data):
    def reject_constant(value):
        raise ValueError(f"invalid measured tools JSON constant: {value}")

    def unique_object(pairs):
        record = {}
        for key, value in pairs:
            require(key not in record, "duplicate measured tools JSON key")
            record[key] = value
        return record

    record = json.loads(data.decode("utf-8"), parse_constant=reject_constant, object_pairs_hook=unique_object)
    # Validate JSON numbers and Unicode without replacing the measured bytes.
    json.dumps(record, ensure_ascii=False, allow_nan=False).encode("utf-8")
    require(isinstance(record, dict) and isinstance(record.get("tools"), list), "measured tools must be an array")
    require(record["tools"], "at least one measured tool required")
    tools, ids = [], set()
    for tool in record["tools"]:
        require(isinstance(tool, dict), "measured tool must be an object")
        tool_id = tool.get("id")
        require(isinstance(tool_id, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", tool_id), "invalid measured tool id")
        require(tool_id != "miner", "the measured tool id miner is reserved")
        require(tool_id not in ids, "duplicate measured tool id")
        entry = {"id": tool_id}
        if "argv" in tool:
            argv = tool["argv"]
            require(isinstance(argv, list) and argv and all(isinstance(arg, str) and "\0" not in arg for arg in argv),
                    "measured tool argv must be a nonempty array of NUL-free strings")
            require(argv[0] == f"/tools/{tool_id}", "measured tool argv must start with /tools/<id>")
            entry["argv"] = argv
        ids.add(tool_id)
        tools.append(entry)
    return tools


def load_tools(path):
    return _parse_tools(path.read_bytes())


def tool_files(records, pairs, test_certificates=False):
    paths = {}
    for pair in pairs:
        tool_id, separator, path = pair.partition("=")
        require(separator and tool_id and path, "tool input must be id=path")
        require(tool_id not in paths, "duplicate tool input id")
        paths[tool_id] = Path(path)
    ids = {record["id"] for record in records if "argv" in record}
    require(set(paths) == ids, "tool input ids must exactly match measured argv entries (missing or extra tool input)")
    files = {}
    for record in records:
        if "argv" not in record:
            continue
        tool_id = record["id"]
        data = paths[tool_id].read_bytes()
        checked_static_elf(data, test_certificates)
        require(test_certificates or STAND_MARKER not in data, "stand wiring found in a tool of a release build")
        files[f"tools/{tool_id}"] = (0o755, data)
    return files


def seller_network_files(records, directory):
    require(any(record["id"] == "seller" and "argv" in record for record in records),
            "network inputs need a started seller in the measured tool record")
    present = {path.name for path in directory.iterdir()}
    inputs = {**SELLER_NETWORK, **SELLER_SANDBOX} if present & set(SELLER_SANDBOX) else SELLER_NETWORK
    inputs = {**inputs, **nitro_network_files(present)}
    require(present == set(inputs), "network inputs must be exactly " + ", ".join(inputs))
    files = {}
    for name, mode in inputs.items():
        data = (directory / name).read_bytes()
        if mode == 0o755:
            checked_static_elf(data)
        place = "etc/tee-miner" if name == "network-release.json" else "etc/tee-miner/seller"
        files[f"{place}/{name}"] = (mode, data)
    return files


def ssh_files(records, directory, packages, pins, extracted, compiler, output, env):
    """The qualification's SSH route: the dropbear tool, its user, static bash and busybox, and the
    seller_run.sh binaries (SSH_ARGV)."""
    require(sorted(path.name for path in directory.iterdir()) == sorted(SSH_INPUTS),
            "qualification SSH inputs must be exactly " + ", ".join(sorted(SSH_INPUTS)))
    ids = [record["id"] for record in records]
    index = ids.index("ssh") if "ssh" in ids else None
    require(index is not None and records[index].get("argv") == SSH_ARGV,
            "the tool record needs the entry ssh with exactly the qualification SSH argv")
    pin = pins["dropbear"]
    archive = (packages / pin["archive"]).read_bytes()
    require(sha256(archive) == pin["archive_sha256"], "dropbear source archive SHA-256 mismatch")
    source = output / "dropbear"
    source.mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:bz2") as members:
        members.extractall(source, filter="data")
    (tree,) = source.iterdir()
    (tree / "localoptions.h").write_text(SSH_OPTIONS)
    flags = ["--disable-zlib", "--disable-syslog", "--disable-lastlog", "--disable-utmp", "--disable-utmpx",
             "--disable-wtmp", "--disable-wtmpx", "--disable-pututline", "--disable-pututxline", "--enable-static"]
    run(["./configure", f"CC={compiler}", *flags], cwd=tree, env=env, capture_output=True)
    run(["make", "PROGRAMS=dropbear", "STATIC=1", "-j1"], cwd=tree, env=env, capture_output=True)
    run(["objcopy", "--strip-all", "--remove-section=.note.gnu.build-id", tree / "dropbear"])
    files = {"tools/ssh": (0o755, (tree / "dropbear").read_bytes()),
             "bin/bash": (0o755, (extracted / "usr/bin/bash-static").read_bytes()),
             "bin/busybox": (0o755, (extracted / "usr/bin/busybox").read_bytes())}
    for name, (_, data) in files.items():
        checked_static_elf(data)
    uid = 1001 + index
    files["etc/passwd"] = (0o644, f"qual:x:{uid}:{uid}::/home/qual:/bin/bash\n".encode())
    files["etc/shells"] = (0o644, b"/bin/bash\n")
    files["home/qual/.ssh/authorized_keys"] = (0o644, (directory / "authorized_keys").read_bytes())
    for name in ["test-seller", "test-miner"]:
        data = (directory / name).read_bytes()
        checked_static_elf(data, markers_allowed=True)
        files[f"bench/{name}"] = (0o755, data)
    return files


def runsc_binary(packages, pins):
    """The pinned runsc member of the pinned gVisor release archive and every `gvisor-bin/`
    sidecar of that archive, each pinned: runsc starts them from `gvisor-bin/` next to itself,
    and no sandbox starts without the Sentry and its helpers."""
    pin = pins["runsc"]
    archive = (packages / pin["archive"]).read_bytes()
    require(sha256(archive) == pin["archive_sha256"], "gVisor release archive SHA-256 mismatch")
    tar = run(["zstd", "-dq", "-c"], input=archive, capture_output=True).stdout
    wanted = {pin["member"]: pin["sha256"], **pin["sidecars"]}
    found = {}
    with tarfile.open(fileobj=io.BytesIO(tar)) as members:
        shipped = sorted(m.name for m in members.getmembers() if m.isfile() and m.name.startswith("gvisor-bin/"))
        require(shipped == sorted(pin["sidecars"]), "the pinned sidecars must be every gvisor-bin/ member of the archive")
        for name, digest in wanted.items():
            member = members.getmember(name)
            require(member.isfile(), f"{name} is not a regular file in the gVisor release archive")
            data = members.extractfile(member).read()
            require(sha256(data) == digest, f"{name.rsplit('/', 1)[-1]} SHA-256 mismatch")
            checked_static_elf(data)
            found[name] = data
    return found.pop(pin["member"]), found


def daughter_files(directory, packages, pins, extracted, supervisor, init):
    """The daughter's measured files and its Artifacts: the rootfs, runsc and enforcement
    artifact {loader, files:[{path, sha256}]} of GOSH Sandbox Extensions (canonical JSON, files
    byte-sorted), which lists the enforcing code the loader runs."""
    require(sorted(path.name for path in directory.iterdir()) == ["network", "rootfs.tar"],
            "daughter inputs must be exactly network/ and rootfs.tar")
    network = directory / "network"
    present = {path.name for path in network.iterdir()}
    network_inputs = {**DAUGHTER_NETWORK, **nitro_network_files(present)}
    require(present == set(network_inputs),
            "daughter network inputs must be exactly " + ", ".join(network_inputs))
    rootfs = (directory / "rootfs.tar").read_bytes()
    runsc, sidecars = runsc_binary(packages, pins)
    # busybox dispatches on its name: `/usr/bin/tar` unpacks the verified rootfs bytes.
    tar = (extracted / "usr/bin/busybox").read_bytes()
    checked_static_elf(tar)
    files = {SUPERVISOR: (0o755, supervisor), "usr/bin/runsc": (0o755, runsc), "usr/bin/tar": (0o755, tar),
             "usr/share/gosh-sandbox/rootfs.tar": (0o644, rootfs)}
    enforcing = {"init": init, SUPERVISOR: supervisor, "usr/bin/runsc": runsc, "usr/bin/tar": tar}
    for name, data in sidecars.items():
        files[f"usr/bin/{name}"] = (0o755, data)
        enforcing[f"usr/bin/{name}"] = data
    stand = (network / "avm-local-stand").read_bytes()
    sdk_stand = sha256(stand) == SDK_STAND_SHA256
    runtime = dict(DAUGHTER_EGRESS)
    if sdk_stand:
        libgcc = f"{GNU_LIB}/libgcc_s.so.1"
        runtime[libgcc] = (libgcc, 0o644)
        enforcing["etc/gosh-sandbox/network/avm-local-stand"] = stand
    else:
        checked_static_elf(stand)
    for name, (source, mode) in runtime.items():
        path = (extracted / source).resolve()
        require(path.is_relative_to(extracted.resolve()) and path.is_file(), f"missing egress file {source}")
        data = path.read_bytes()
        require(data[:6] == b"\x7fELF\x02\x01", f"{source} is not an ELF64 file")
        files[name] = (mode, data)
        enforcing[name] = data
    enforcement = json.dumps({"files": [{"path": "/" + name, "sha256": sha256(data)} for name, data in sorted(enforcing.items())],
                              "loader": "/" + SUPERVISOR}, sort_keys=True, separators=(",", ":")).encode()
    files["usr/share/gosh-sandbox/enforcement"] = (0o644, enforcement)
    for name, mode in network_inputs.items():
        data = stand if name == "avm-local-stand" else (network / name).read_bytes()
        files[f"etc/gosh-sandbox/network/{name}"] = (mode, data)
    artifacts = {"rootfs_sha256": sha256(rootfs), "runsc_sha256": sha256(runsc), "enforcement_sha256": sha256(enforcement)}
    return files, artifacts


def initramfs(files, epoch):
    entries = {}
    for name, (mode, data) in files.items():
        path = Path(name)
        require(not path.is_absolute() and name and ".." not in path.parts and "\0" not in name
                and path.parts[0] != "dev" and str(path) == name, "unsafe initramfs path")
        require(mode in [0o644, 0o755], "unexpected initramfs mode")
        entries[name] = (stat.S_IFREG | mode, data)
        for parent in path.parents:
            if str(parent) != ".":
                require(str(parent) not in files, "file/directory collision")
                entries[str(parent)] = (stat.S_IFDIR | 0o755, b"")
    raw = bytearray()
    for inode, (name, (mode, data)) in enumerate([*sorted(entries.items()), ("TRAILER!!!", (0, b""))], 1):
        encoded = name.encode() + b"\0"
        fields = [inode, mode, 0, 0, 1, epoch, len(data), 0, 0, 0, 0, len(encoded), 0]
        require(all(0 <= field <= 0xffffffff for field in fields), "cpio field overflow")
        raw.extend(b"070701" + "".join(f"{field:08x}" for field in fields).encode() + encoded)
        raw.extend(b"\0" * (-len(raw) % 4))
        raw.extend(data)
        raw.extend(b"\0" * (-len(raw) % 4))
    raw.extend(b"\0" * (-len(raw) % 512))
    compressed = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=compressed, mode="wb", compresslevel=9, mtime=0) as stream:
        stream.write(raw)
    return compressed.getvalue()


def checked_modules(modules):
    loaded = set()
    for name, data in modules.items():
        metadata = re.findall(rb"\0depends=([^\0]*)\0", data)
        require(len(metadata) == 1, f"missing/ambiguous module dependencies: {name}")
        for dependency in metadata[0].decode().split(","):
            require(not dependency or dependency.replace("-", "_") in loaded,
                    f"{name} requires {dependency} to be loaded first")
        loaded.add(name.replace("-", "_"))


def context_identity():
    paths = {REPO / name for name in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "deploy/profiles.json", "contracts/avm-sdk.json"]}
    for directory in ["crates", "contracts/common", "contracts/mining_root", "vendor/reqwest", "vendor/sev-8.0.0", "vendor/dcap-qvl-0.7.0", "vendor/der-0.7.10", "tests/provider-fixture", "deploy/uki"]:
        paths.update(path for path in (REPO / directory).rglob("*")
                     if path.is_file() and not {"target", "__pycache__"} & set(path.relative_to(REPO).parts))
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(str(path.relative_to(REPO)).encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def executable_identity(name):
    if name in ["rustc", "cargo"]:
        path = Path(run(["rustup", "which", name], capture_output=True, text=True).stdout.strip())
    else:
        path = Path(shutil.which(name)).resolve()
    version = run([path, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    return {"sha256": sha256(path.read_bytes()), "version": version}


def toolchain_identity(sysroot, host):
    """The rustup components that build the image: rustc (the driver, LLVM and rust-lld), cargo and the
    standard library of the host (build scripts, proc macros) and of the target. SHA-256 over every file
    that their manifests in lib/rustlib list, so other installed targets and components do not count; a
    missing component or listed file fails the build."""
    sysroot = Path(sysroot)
    components = sorted({f"rustc-{host}", f"cargo-{host}", f"rust-std-{host}", f"rust-std-{TARGET}"})
    paths = set()
    for component in components:
        manifest = sysroot / "lib/rustlib" / f"manifest-{component}"
        require(manifest.is_file(), f"the Rust toolchain has no {component} component")
        for entry in manifest.read_text().splitlines():
            kind, _, name = entry.partition(":")
            require(kind == "file" and (sysroot / name).is_file(), f"{component}: no file for manifest entry {entry}")
            paths.add(sysroot / name)
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(str(path.relative_to(sysroot)).encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return {"components": components, "sha256": digest.hexdigest()}


def expected_measurements(measure, firmware_dir, uki, release_id, *, daughter=False):
    """One row for each launch configuration: the vCPU type enters the measurement, so each plan has one
    expected measurement for each admitted processor product (technical section 3.5)."""
    rows = []
    for configuration in json.loads((HERE / "configurations.json").read_bytes()):
        if daughter and configuration["vcpus"] != 1:
            continue
        firmware = firmware_dir / (configuration["firmware_sha256"] + ".fd")
        require(sha256(firmware.read_bytes()) == configuration["firmware_sha256"], "provider firmware SHA-256 mismatch")
        command = [measure, "--mode", "snp", "--vcpus", str(configuration["vcpus"]), "--vcpu-type", configuration["vcpu_type"],
                   "--vmm-type", "QEMU", "--guest-features", hex(configuration["guest_features"]),
                   "--ovmf", firmware, "--kernel", uki]
        measurement = run(command, capture_output=True, text=True).stdout.strip()
        require(re.fullmatch(r"[0-9a-f]{96}", measurement), "invalid calculated SNP measurement")
        rows.append({**configuration, "release_id": release_id, "measurement": measurement})
    return rows


def built_module(name, source, extracted, output):
    """The kernel module of `source`; without debug sections and the build ID its bytes do not depend on the directory."""
    shutil.copytree(source, output / name)
    module = output / name / (name + ".ko")
    run(["make", "-C", extracted / f"usr/src/linux-headers-{KERNEL}", f"M={module.parent}", "modules"], env={"PATH": os.environ["PATH"]})
    run(["objcopy", "--strip-debug", "--remove-section=.note.gnu.build-id", module])
    return module.read_bytes()


def build(packages, firmware_dir, measure, output, tools=(), test_certificates=False, test_tools_record=None,
          seller_network=None, daughter=None, qualification_policy=False, qualification_ssh=None):
    # Technical section 3.5: with the seller program's network inputs the record is the release's, which starts
    # the seller. Section 15: a test build may carry its own record; its seller has its stand wiring, and the
    # argv names the stand, or the seller reads its network inputs. This build makes the seller of both.
    require(test_tools_record is None or test_certificates, "a test tool record needs --test-certificates")
    require(not qualification_policy or (test_certificates and daughter is None),
            "the qualification policy needs a miner's test build")
    require(qualification_ssh is None or (test_certificates and daughter is None),
            "the qualification SSH route needs a miner's test build")
    require(daughter is None or not (tools or test_tools_record or seller_network),
            "a daughter image runs the supervisor, not the miner's tools or seller")
    record_path = test_tools_record or HERE / ("seller-tools.json" if seller_network else "tools.json")
    tool_record = record_path.read_bytes()
    measured_tools = _parse_tools(tool_record)
    seller_argv = next((record["argv"] for record in measured_tools if record["id"] == "seller" and "argv" in record), [])
    built_seller = bool(seller_argv) and (test_tools_record is not None or seller_network is not None)
    test_seller = built_seller and test_certificates
    require(not (built_seller and any(pair.startswith("seller=") for pair in tools)),
            "the build makes the seller of this tool record itself")
    # That seller and the qualification's ssh tool are built here, so their pairing waits for the build.
    deferred = built_seller or qualification_ssh is not None
    tool_binaries = {} if deferred else tool_files(measured_tools, tools, test_certificates)
    require(not test_seller or (seller_argv[1:2] == ["--stand"]) != (seller_network is not None),
            "a test build's seller needs exactly one of its stand and network inputs")
    network_files = {} if seller_network is None else seller_network_files(measured_tools, seller_network)
    require(output.is_absolute(), "output must be absolute")
    output.mkdir(parents=True, exist_ok=False)
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    require(0 <= epoch <= 0xffffffff, "invalid SOURCE_DATE_EPOCH")
    before = context_identity()
    require(record_path.read_bytes() == tool_record,
            "measured tool record changed during preflight")
    staged_tools = output / "tools.json"
    staged_tools.write_bytes(tool_record)
    head = run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    toolchain = tomllib.loads((REPO / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", toolchain), "Rust toolchain must be an exact release")
    require(run(["rustc", "--version"], capture_output=True, text=True).stdout.split()[1] == toolchain, "rustc differs from rust-toolchain.toml")
    pins = authenticated_packages(packages, output)
    extracted = output / "extracted"
    extracted.mkdir()
    for record in pins["packages"].values():
        run(["dpkg-deb", "-x", packages / Path(record["filename"]).name, extracted])
    modules = {}
    order = ["isofs", "nvme-auth", "nvme-core", "nvme", "tsm", "sev-guest"]
    require([module["name"] for module in pins["modules"]] == order, f"release requires exactly {', '.join(order)} in that load order")
    # A daughter also loads the modules of its BYOP egress, after these (tee-miner-init).
    module_pins = pins["modules"] + (pins["daughter_modules"] if daughter is not None else [])
    for module in module_pins:
        name = module["name"]
        if "source" in module:
            data = built_module(name, REPO / module["source"], extracted, output)
            if sha256(data) != module["sha256"]:
                built_with = [executable_identity(tool)["version"] for tool in ["gcc", "ld"]]
                raise ValueError(f"module SHA-256 mismatch: {name}: {sha256(data)} built with {built_with}, "
                                 f"pinned {module['sha256']} built with {module['built_with']}")
        else:
            matches = list(extracted.rglob(name + ".ko.zst"))
            require(len(matches) == 1, f"missing/ambiguous {name} module")
            data = run(["zstd", "-dq", "-c", matches[0]], capture_output=True).stdout
            require(data.endswith(b"~Module signature appended~\n"), "module signature missing")
        require(sha256(data) == module["sha256"], f"module SHA-256 mismatch: {name}")
        modules[name] = data
    checked_modules(modules)
    compiler = output / "musl-gcc"
    specs = extracted / "usr/lib/x86_64-linux-musl/musl-gcc.specs"
    specs.write_text(specs.read_text().replace("/usr/", str(extracted) + "/usr/").replace("/lib/ld-musl", str(extracted) + "/lib/ld-musl"))
    compiler.write_text("#!/bin/sh\nexec " + shlex.quote(shutil.which("gcc")) + " -specs=" + shlex.quote(str(specs)) + ' "$@"\n')
    compiler.chmod(0o755)
    env = os.environ.copy()
    require(not any(env.get(key) for key in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CFLAGS", "CARGO_BUILD_RUSTFLAGS"]), "external compiler flags are not release inputs")
    env.update({"CARGO_TARGET_DIR": str(output / "cargo-target"), "CC_x86_64_unknown_linux_musl": str(compiler),
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER": str(compiler),
                "RUSTUP_TOOLCHAIN": toolchain, "CARGO_INCREMENTAL": "0"})
    cargo_home = Path(env.get("CARGO_HOME") or Path.home() / ".cargo")
    mappings = [(REPO, "/build/source"), (output, "/build/output"), (cargo_home, "/build/cargo")]
    env["RUSTFLAGS"] = " ".join(f"--remap-path-prefix={source}={target}" for source, target in mappings)
    env["CFLAGS"] = " ".join(f"-ffile-prefix-map={source}={target}" for source, target in mappings)
    features = ["--features", "tee-miner/test-certificates"] if test_certificates else []
    if daughter is not None:
        features = ["-p", "sandbox-supervisor",
                    *(["--features", "sandbox-supervisor/test-certificates"] if test_certificates else [])]
    if built_seller:
        features = ["-p", "tee-seller"]
        if test_seller:
            features += ["--features", "tee-miner/test-certificates,tee-seller/test-certificates"]
    if qualification_policy:
        # Technical section 6.2: the SNP live qualification's miner holds its release policy.
        features[-1] += ",tee-miner/qualification-policy"
    run(["cargo", "build", "--release", "--locked", "--target", TARGET, "-p", "tee-miner", "-p", "tee-miner-init", *features],
        cwd=REPO, env=env)
    ssh = {} if qualification_ssh is None else ssh_files(measured_tools, qualification_ssh, packages, pins, extracted,
                                                         compiler, output, env)
    if deferred:
        built = [f"seller={output}/cargo-target/{TARGET}/release/tee-seller"] if built_seller else []
        if ssh:
            (output / "ssh-tool").write_bytes(ssh.pop("tools/ssh")[1])
            built.append(f"ssh={output}/ssh-tool")
        tool_binaries = tool_files(measured_tools, [*tools, *built], test_certificates)
    if test_seller:
        require(STAND_MARKER in tool_binaries["tools/seller"][1], "the test build's seller must hold its stand wiring")
    binaries = {}
    for image_name, binary_name in [("init", "tee-miner-init"), ("tee-miner", "tee-miner")]:
        data = (output / "cargo-target" / TARGET / "release" / binary_name).read_bytes()
        checked_static_elf(data, test_certificates and image_name == "tee-miner")
        binaries[image_name] = data
    if test_certificates:
        require(TEST_BUILD_MARKER in binaries["tee-miner"], "a test build's miner must hold its mark")
    run([output / "cargo-target" / TARGET / "release/tee-miner-init", "--check-tools", staged_tools])
    daughter_artifacts = None
    if daughter is None:
        files = {name: (0o755, data) for name, data in binaries.items()}
        files.update(tool_binaries)
        files.update(network_files)
        files.update(ssh)
        files["etc/tee-miner/tools.json"] = (0o644, tool_record)
        if test_certificates:  # Technical section 4: the test profiles enter no release.
            files["etc/tee-miner/profiles.json"] = (0o644, (REPO / "deploy/profiles.json").read_bytes())
    else:
        supervisor = (output / "cargo-target" / TARGET / "release" / "sandbox-supervisor").read_bytes()
        checked_static_elf(supervisor, test_certificates)
        if test_certificates:
            require(TEST_BUILD_MARKER in supervisor, "a test build's supervisor must hold its mark")
        files, daughter_artifacts = daughter_files(daughter, packages, pins, extracted, supervisor, binaries["init"])
        files["init"] = (0o755, binaries["init"])
    files["etc/resolv.conf"] = (0o644, b"")
    for name, data in modules.items():
        files[f"lib/modules/{name}.ko"] = (0o644, data)
    # Only these measured regular files enter the root; devtmpfs supplies devices.
    initrd = initramfs(files, epoch)
    (output / "initrd.cpio.gz").write_bytes(initrd)
    kernel = extracted / f"boot/vmlinuz-{KERNEL}"
    stub = extracted / "usr/lib/systemd/boot/efi/linuxx64.efi.stub"
    ukify = extracted / "usr/lib/systemd/ukify"
    uki_env = env.copy()
    uki_env["PYTHONPATH"] = str(extracted / "usr/lib/python3/dist-packages")
    # An explicit empty config prevents host ukify.conf from supplying sections.
    config = output / "ukify.conf"
    config.write_bytes(b"")
    run([sys.executable, ukify, "--config", config, "build", "--stub", stub, "--linux", kernel,
         "--initrd", output / "initrd.cpio.gz", "--cmdline", CMDLINE,
         "--os-release", "@" + str(HERE / "os-release"), "--uname", KERNEL, "--output", output / "tee-miner.efi"], env=uki_env)
    uki = (output / "tee-miner.efi").read_bytes()
    require(len(uki) < 128 * 1024 * 1024, "UKI exceeds the first tariff's conservative memory budget")
    release_id = sha256(uki)
    version = run([measure, "--version"], capture_output=True, text=True).stdout.strip()
    require(version.endswith("0.0.13"), "sev-snp-measure must be pinned to 0.0.13")
    python = measure.parent / "python"
    requirements = (HERE / "measure-requirements.txt").read_text()
    versions = run([python, "-c", "import importlib.metadata,json; print(json.dumps({n:importlib.metadata.version(n) for n in ['sev-snp-measure','cryptography','cffi','pycparser']}))"], capture_output=True, text=True)
    versions = json.loads(versions.stdout)
    for name, installed in versions.items():
        require(f"{name}=={installed} --hash=sha256:" in requirements, f"measurement dependency not pinned: {name}")
    rows = expected_measurements(measure, firmware_dir, output / "tee-miner.efi", release_id, daughter=daughter is not None)
    for row in rows:
        write_json(output / f"policy-{row['firmware_sha256'][:12]}-{row['vcpus']}-{row['vcpu_type']}.json", row)
    require(context_identity() == before, "source inputs changed during the build")
    sysroot = run(["rustc", "--print", "sysroot"], capture_output=True, text=True).stdout.strip()
    host = re.search(r"^host: (\S+)$", run(["rustc", "-vV"], capture_output=True, text=True).stdout, re.MULTILINE).group(1)
    def package(name):
        return pins["packages"][name]
    release = {
        "form": "uki", "release_id": release_id, "source_date_epoch": epoch, "cmdline": CMDLINE,
        "source": {"head": head, "context_sha256": before, "cargo_lock_sha256": sha256((REPO / "Cargo.lock").read_bytes()), "rust_toolchain": toolchain},
        "kernel": {"package": package("linux-image-" + KERNEL), "sha256": sha256(kernel.read_bytes())},
        "modules": {module["name"]: {**({"source": module["source"]} if "source" in module else {"package": package(module["package"])}),
                     "sha256": sha256(modules[module["name"]]), "bytes": len(modules[module["name"]])} for module in module_pins},
        "module_load_order": list(modules),
        "stub": {"package": package("systemd-boot-efi"), "sha256": sha256(stub.read_bytes())},
        "ukify": {"package": package("systemd-ukify"), "sha256": sha256(ukify.read_bytes())},
        "archive_authentication": {"keyring_sha256": pins["archive_keyring_sha256"], "metadata": pins["metadata"]},
        "build_tools": {**{name: executable_identity(name) for name in BUILD_TOOLS},
                        "rust-toolchain": toolchain_identity(sysroot, host)},
        "build_packages": pins["packages"],
        "measurement_tool": {"versions": versions, "requirements_sha256": sha256(requirements.encode()), "vmm_type": "QEMU"},
        "os_release_sha256": sha256((HERE / "os-release").read_bytes()),
        "initrd": {"sha256": sha256(initrd), "bytes": len(initrd), "uncompressed_bytes": len(gzip.decompress(initrd)),
                   "cpio": {"format": "newc", "entry_order": "lexicographic", "uid": 0, "gid": 0, "mtime": epoch,
                            "alignment": 4, "block_size": 512, "inode_start": 1, "nlink": 1,
                            "devmajor": 0, "devminor": 0, "rdevmajor": 0, "rdevminor": 0},
                   "compression": {"format": "gzip", "level": 9, "mtime": 0, "filename": ""},
                   "files": {name: {"sha256": sha256(data), "bytes": len(data), "mode": oct(mode)} for name, (mode, data) in sorted(files.items())}},
        "uki_bytes": len(uki), "expected_measurements": rows,
    }
    if daughter_artifacts is not None:
        # The ProfileEntry Artifacts of the daughter manifest that admits this image.
        release["daughter"] = {"artifacts": daughter_artifacts, "runsc": pins["runsc"]}
    if test_certificates:
        # Technical section 8.1: a test build is never a release; tests/hardware/policy/policy.py refuses
        # this record unless --test-build is given, which only the live harness passes.
        release["test_build"] = True
    write_json(output / "release.json", release)
    print(f"release_id={release_id} bytes={len(uki)}")


def check_network_files(directory, *, daughter=False):
    """Refuses network inputs whose verifier executables are not the code of the network's accounts."""
    sys.path.insert(0, str(REPO / "deploy"))
    import network_files
    network_files.check_directory(directory, daughter=daughter)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", type=Path, help="download pinned Ubuntu inputs into a new directory, then exit")
    parser.add_argument("--packages", type=Path)
    parser.add_argument("--firmware-dir", type=Path)
    parser.add_argument("--measure", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--tool", action="append", default=[], metavar="ID=PATH", help="static tool ELF paired with each measured tools.json argv entry")
    parser.add_argument("--test-certificates", action="store_true", help="test build for release-candidate runs, never a "
                        "release: the miner has test profiles, test keys and diagnostics")
    parser.add_argument("--test-tools-record", type=Path, help="test builds only: the measured tool record instead of "
                        "tools.json; a seller argv there makes this build include the seller with its stand wiring")
    parser.add_argument("--qualification-policy", action="store_true", help="test builds only: the miner holds the "
                        "handoff release policy of crates/tee-miner/qualification-policy.json")
    parser.add_argument("--qualification-ssh", type=Path, help="test builds only: the SNP live qualification's "
                        "remote load route, a directory of exactly " + ", ".join(sorted(SSH_INPUTS)) + "; the tool "
                        "record needs the entry ssh with the argv SSH_ARGV")
    parser.add_argument("--seller-network", type=Path, help="the seller program's network inputs (technical section "
                        "3.5), which make this build include the seller and start it (seller-tools.json): a "
                        "directory of exactly " + ", ".join(SELLER_NETWORK) +
                        "; a sandbox parent adds " + ", ".join(SELLER_SANDBOX))
    parser.add_argument("--daughter", type=Path, help="build a GOSH Sandbox daughter image instead of the miner's: a "
                        "directory of exactly rootfs.tar (deploy/sandbox/build.sh) and network/ (" + ", ".join(DAUGHTER_NETWORK) + ")")
    args = parser.parse_args()
    if args.fetch:
        download_inputs(args.fetch)
    else:
        require(all([args.packages, args.firmware_dir, args.measure, args.output]), "--packages, --firmware-dir, --measure and --output are required")
        if args.seller_network:
            check_network_files(args.seller_network.resolve())
        elif args.daughter:
            check_network_files((args.daughter / "network").resolve(), daughter=True)
        build(args.packages.resolve(), args.firmware_dir.resolve(), args.measure.absolute(), args.output, args.tool,
              test_certificates=args.test_certificates,
              test_tools_record=args.test_tools_record and args.test_tools_record.resolve(),
              seller_network=args.seller_network and args.seller_network.resolve(),
              daughter=args.daughter and args.daughter.resolve(),
              qualification_policy=args.qualification_policy,
              qualification_ssh=args.qualification_ssh and args.qualification_ssh.resolve())


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        print(f"UKI build failed: {error}", file=sys.stderr)
        sys.exit(1)
