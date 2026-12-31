#!/usr/bin/env python3
"""Build the deployment module's AWS Nitro Enclave image (EIF) for Graviton
parents from pinned, authenticated local inputs (technical section 22)."""
import argparse
import base64
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import stat
import struct
import subprocess
import sys
import tarfile
import tomllib
import urllib.request
import zlib

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
TARGET = "aarch64-unknown-linux-musl"
ZIG_TARGET = "aarch64-linux-musl"
HEADER_BYTES = 548
MAX_SECTIONS = 32
KERNEL, CMDLINE, RAMDISK, METADATA = 1, 2, 3, 5
DEFAULT_MEMORY = 1 << 30
DEFAULT_CPUS = 2
ROOT_DIRECTORIES = ["dev", "proc", "run", "sys", "tmp", "var"]
TEST_MARKERS = [b"TEE_MINER_BENCH_", b"LOCAL_BENCH_KEY", b"LOCAL DUMMY ATTESTATION", b"LOCAL FAKE NSM DOCUMENT"]
# The errors of the local stand's wiring, which only test builds hold (technical section 8.1).
STAND_MARKERS = [b"cannot reach parent stand", b"cannot build stand client"]
# `network`, the seller program's network inputs (technical section 3.5, market D1), in release builds; a test build has
# exactly one of `network` and `local_stand`, and its order worker runs on that one.
# `wallet_code`, the hashes of the committed standard wallet code (market K1), goes with `network`.
# `verifier_executables` (market K4, technical section 15) and `daughters` (GOSH Sandbox Extensions X14) are optional.
BUNDLE_FIELDS = {"profiles", "releases", "policy", "collateral", "local_stand", "network", "wallet_code",
                 "verifier_executables", "daughters"}
OPTIONAL_FIELDS = {"local_stand", "network", "wallet_code", "verifier_executables", "daughters"}
WASM_MAGIC = b"\0asm\x01\0\0\0"
# The vCPU type that measures a release for each processor product: the type VPSBG presents on hosts of that
# product (technical section 3.5).
VCPU_TYPES = {"turin": "EPYC-Turin", "milan": "EPYC-Milan"}
# Frozen: crates come only from the CARGO_HOME that `cargo fetch --locked` prepared.
CARGO_BUILD = ["cargo", "build", "--release", "--frozen", "--target", TARGET, "-p", "tee-deploy",
               "--bin", "tee-deploy", "--bin", "tee-deploy-parent"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical_base64(text):
    """The bytes of one standard padded base64 string that decodes canonically, else None."""
    try:
        data = base64.b64decode(text, validate=True)
    except (TypeError, ValueError):
        return None
    return data if base64.b64encode(data).decode() == text else None


def vcek_product(der):
    """The processor product that a VCEK names in AMD's extension 1.3.6.1.4.1.3704.1.2 (an IA5 string, for example
    `Milan-B0`), as the packaged policy writes it, else None."""
    found = re.search(re.escape(bytes.fromhex("06092b060104019c780102")) + rb"\x04.\x16.([A-Za-z]+)", der, re.DOTALL)
    return found and found[1].decode().lower()


def check_packaged_releases(bundle_record):
    """Market K4, technical section 15: each verifier executable is the canonical base64 of a WASM module.
    GOSH Sandbox Extensions X14: each daughter is {manifest, artifact} in canonical base64, the artifact is the one
    the manifest launches and names as its release, and the releases are sorted, unique and no miner release.
    The module checks the rest of each opening when it starts (crates/tee-deploy runtime.rs, lib.rs)."""
    executables = bundle_record.get("verifier_executables", [])
    require(isinstance(executables, list)
            and all((canonical_base64(wasm) or b"").startswith(WASM_MAGIC) for wasm in executables),
            "invalid packaged verifier executable")
    daughters = bundle_record.get("daughters", [])
    require(isinstance(daughters, list), "invalid packaged daughter")
    miner_releases = {release["release_id"].lower() for release in bundle_record["releases"]} if daughters else set()
    previous = ""
    for daughter in daughters:
        require(isinstance(daughter, dict) and set(daughter) == {"manifest", "artifact"}, "invalid packaged daughter")
        manifest_bytes, artifact = canonical_base64(daughter["manifest"]), canonical_base64(daughter["artifact"])
        require(manifest_bytes is not None and artifact, "invalid packaged daughter")
        try:
            manifest = json.loads(manifest_bytes)
        except ValueError:
            manifest = None
        launch = manifest.get("launch") if isinstance(manifest, dict) else None
        digest = sha256(artifact)
        require(isinstance(launch, dict) and launch.get("compose_sha256", launch.get("image_sha256")) == digest
                and manifest.get("release_id") == digest and digest > previous and digest not in miner_releases,
                "invalid packaged daughter")
        previous = digest


def run(command, **kwargs):
    return subprocess.run([str(part) for part in command], check=True, **kwargs)


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def load_pins():
    return json.loads((HERE / "inputs.json").read_bytes())


def pinned_files(pins):
    """File name -> (download URL, SHA-256) for every pinned input."""
    cli = pins["nitro_cli"]
    files = {name: (cli["base_url"] + name, digest) for name, digest in cli["blobs"].items()}
    files[Path(pins["zig"]["url"]).name] = (pins["zig"]["url"], pins["zig"]["sha256"])
    return files


def download_inputs(destination):
    """Each download directory is new; nothing is installed on the host."""
    destination.mkdir(parents=True, exist_ok=False)
    for name, (url, expected) in pinned_files(load_pins()).items():
        with urllib.request.urlopen(url) as response:
            data = response.read()
        require(sha256(data) == expected, f"download SHA-256 mismatch: {name}")
        (destination / name).write_bytes(data)


def checked_inputs(directory):
    """Pinned file name -> bytes, after every SHA-256 matches its pin."""
    inputs = {}
    for name, (_, expected) in pinned_files(load_pins()).items():
        data = (directory / name).read_bytes()
        require(sha256(data) == expected, f"input SHA-256 mismatch: {name}")
        inputs[name] = data
    return inputs


def cpio(files, directories, epoch):
    """Uncompressed newc archive owned by root at `epoch`. `files` maps a relative
    path to (permissions, bytes); `directories` and the parents of every file
    are 0755 directories. Entries are in lexicographic order."""
    for name in [*files, *directories]:
        require(name and not name.startswith("/") and "\0" not in name
                and all(part not in ("", ".", "..") for part in name.split("/")), "unsafe ramdisk path")
    entries = {}
    for name, (mode, data) in files.items():
        require(mode in (0o644, 0o755), "unexpected ramdisk mode")
        entries[name] = (stat.S_IFREG | mode, data)
    parents = [name.rsplit("/", 1)[0] for name in files if "/" in name]
    for name in [*directories, *parents]:
        parts = name.split("/")
        for depth in range(1, len(parts) + 1):
            parent = "/".join(parts[:depth])
            require(parent not in files, "file/directory collision")
            entries[parent] = (stat.S_IFDIR | 0o755, b"")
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
    return bytes(raw)


def bootstrap_ramdisk(init, nsm, epoch):
    """The AWS bootstrap: init loads nsm.ko, reports readiness and starts `cmd`."""
    return cpio({"init": (0o755, init), "nsm.ko": (0o755, nsm)}, ["dev"], epoch)


def customer_ramdisk(module, epoch):
    """The root init enters: only the static module. With an empty `env` file the
    AWS init passes only its default PATH."""
    return cpio({"cmd": (0o644, b"/tee-deploy\n"), "env": (0o644, b""), "rootfs/tee-deploy": (0o755, module)},
                ["rootfs/" + name for name in ROOT_DIRECTORIES], epoch)


def metadata(kernel_config, epoch):
    """The unmeasured EIF metadata section in nitro-cli's EifIdentityInfo form,
    with the build time taken from SOURCE_DATE_EPOCH."""
    words = re.split(r"[ /-]", kernel_config.decode().splitlines()[2])
    version = tomllib.loads((REPO / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    record = {
        "ImageName": "tee-deploy",
        "ImageVersion": version,
        "BuildMetadata": {
            "BuildTime": datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat(),
            "BuildTool": "deploy/nitro/build.py",
            "BuildToolVersion": version,
            "OperatingSystem": words[1],
            "KernelVersion": words[3],
        },
        "DockerInfo": None,
        "CustomMetadata": None,
    }
    return json.dumps(record, separators=(",", ":")).encode()


def eif(kernel, cmdline, metadata_section, ramdisks):
    """EIF version 4 for arm64 in nitro-cli's layout: the header, then kernel,
    cmdline, metadata and ramdisk sections, each after a 12-byte section header.
    The CRC-32 covers every byte except its own header field."""
    parts = [(KERNEL, kernel), (CMDLINE, cmdline), (METADATA, metadata_section)]
    parts += [(RAMDISK, ramdisk) for ramdisk in ramdisks]
    require(len(parts) <= MAX_SECTIONS, "too many EIF sections")
    offsets, sizes, body = [], [], bytearray()
    for kind, data in parts:
        offsets.append(HEADER_BYTES + len(body))
        sizes.append(len(data))
        body.extend(struct.pack(">HHQ", kind, 0, len(data)) + data)
    unused = [0] * (MAX_SECTIONS - len(parts))
    header = struct.pack(">4sHHQQHH32Q32QI", b".eif", 4, 0x1, DEFAULT_MEMORY, DEFAULT_CPUS, 0, len(parts),
                         *offsets, *unused, *sizes, *unused, 0)
    return header + struct.pack(">I", zlib.crc32(header + body)) + bytes(body)


def pcrs(kernel, cmdline, ramdisks):
    """PCR0 measures the kernel, cmdline and all ramdisks; PCR1 the kernel, cmdline
    and bootstrap ramdisk; PCR2 the other ramdisks. Each is one SHA-384 extend
    of a zero register with the digest of that data."""
    def extend(*parts):
        return hashlib.sha384(b"\0" * 48 + hashlib.sha384(b"".join(parts)).digest()).hexdigest()
    return {"PCR0": extend(kernel, cmdline, *ramdisks), "PCR1": extend(kernel, cmdline, ramdisks[0]),
            "PCR2": extend(*ramdisks[1:])}


def checked_static_elf(data, test_certificates=False):
    require(data[:6] == b"\x7fELF\x02\x01" and len(data) >= 64, "expected ELF64 little endian")
    require(struct.unpack_from("<H", data, 18)[0] == 183, "expected aarch64 ELF")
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
            for entry in range(start, start + length, 16):
                tag = struct.unpack_from("<q", data, entry)[0]
                require(tag != 1, "ELF must not need a dynamic library")
                if tag == 0:
                    break
            else:
                raise ValueError("unterminated ELF dynamic table")
    for marker in TEST_MARKERS if test_certificates else TEST_MARKERS + STAND_MARKERS:
        require(marker not in data, "test-only marker found in production ELF")


def files_identity(root, paths):
    """SHA-256 over each file's path relative to `root` and its SHA-256, in path order."""
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(str(path.relative_to(root)).encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def context_identity():
    paths = {REPO / name for name in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"]}
    for directory in ["crates", "contracts/common", "contracts/mining_root", "vendor/reqwest", "vendor/sev-8.0.0", "vendor/dcap-qvl-0.7.0", "vendor/der-0.7.10", "deploy/nitro"]:
        paths.update(path for path in (REPO / directory).rglob("*")
                     if path.is_file() and not {"target", "__pycache__"} & set(path.relative_to(REPO).parts))
    return files_identity(REPO, paths)


def executable_identity(path, *arguments):
    """The SHA-256 of the executable at `path` and the first line it prints for `arguments`."""
    version = run([path, *arguments], capture_output=True, text=True).stdout.splitlines()[0]
    return {"sha256": sha256(Path(path).read_bytes()), "version": version}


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
    return {"components": components, "sha256": files_identity(sysroot, paths)}


def toolchain():
    """The exact Rust release of rust-toolchain.toml, with its aarch64 musl std and
    rust-lld, and the identities of the tools and the std that build the image."""
    channel = tomllib.loads((REPO / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", channel), "Rust toolchain must be an exact release")
    env = {**os.environ, "RUSTUP_TOOLCHAIN": channel}
    version = run(["rustc", "-vV"], capture_output=True, text=True, env=env).stdout
    require(version.split()[1] == channel, "rustc differs from rust-toolchain.toml")
    host = re.search(r"^host: (\S+)$", version, re.MULTILINE).group(1)
    sysroot = Path(run(["rustc", "--print", "sysroot"], capture_output=True, text=True, env=env).stdout.strip())
    std = sysroot / "lib/rustlib" / TARGET
    require((std / "lib").is_dir(), f"run: rustup target add {TARGET}")
    linker = sysroot / "lib/rustlib" / host / "bin/rust-lld"
    require(linker.is_file(), "the Rust toolchain has no rust-lld")
    tools = {name: executable_identity(run(["rustup", "which", name], capture_output=True, text=True, env=env).stdout.strip(),
                                       "--version") for name in ["rustc", "cargo"]}
    tools["rust-lld"] = executable_identity(linker, "-flavor", "gnu", "--version")
    tools["python3"] = executable_identity(Path(sys.executable).resolve(), "--version")
    tools["rust-toolchain"] = toolchain_identity(sysroot, host)
    return channel, linker, tools, files_identity(std, [path for path in std.rglob("*") if path.is_file()])


def build(inputs_directory, bundle, output, test_certificates=False):
    require(output.is_absolute(), "output must be absolute")
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    require(0 <= epoch <= 0xffffffff, "invalid SOURCE_DATE_EPOCH")
    bundle_bytes = bundle.read_bytes()
    bundle_record = json.loads(bundle_bytes)
    require(isinstance(bundle_record, dict), "invalid module bundle")
    require(not test_certificates or ("local_stand" in bundle_record) != ("network" in bundle_record),
            "a test bundle needs exactly one of `local_stand` and `network`")
    require(test_certificates or isinstance(bundle_record.get("network"), dict),
            "a release bundle needs the network inputs `network`")
    require(isinstance(bundle_record.get("network", {}), dict), "the network inputs `network` must be an object")
    code = bundle_record.get("wallet_code")
    require("network" not in bundle_record or isinstance(code, dict) and set(code) == {"code_hash", "descriptor_hash"}
            and all(isinstance(text, str) and re.fullmatch("[0-9a-f]{64}", text) for text in code.values()),
            "the network inputs need `wallet_code` with `code_hash` and `descriptor_hash`")
    required_fields = BUNDLE_FIELDS - OPTIONAL_FIELDS
    require(required_fields <= set(bundle_record) <= BUNDLE_FIELDS, "invalid module bundle")
    check_packaged_releases(bundle_record)
    stand = bundle_record.get("local_stand")
    purchase_guard = isinstance(stand, dict) and stand.get("purchase_new_server", False)
    require(type(purchase_guard) is bool, "invalid test purchase guard flag")
    require(not purchase_guard or test_certificates, "purchase guard requires a test build")
    # Technical section 22.4: the packaged policy has the rows of a product only when each packaged release has an
    # expected measurement for that product, so that a host of a product without one is a wrong host.
    snp = bundle_record["policy"].get("snp", {})
    measured = {(row["release_id"].lower(), row["vcpu_type"]) for row in snp.get("uki", [])}
    for product in {row["product"] for row in snp.get("platforms", [])}:
        require(all((release["release_id"].lower(), VCPU_TYPES.get(product)) in measured
                    for release in bundle_record["releases"]),
                "a platform row's product has no expected measurement in every packaged release")
    # And the module packages the ARK, ASK, CRL and one VCEK of every product with a VCEK row.
    chains = [item["data"] for item in bundle_record["collateral"] if item["kind"] == "snp"]
    packaged = {(hashlib.sha256(base64.b64decode(chain["ark_der"])).hexdigest(),
                 vcek_product(base64.b64decode(chain["vek_der"]))) for chain in chains
                if chain["intermediate_der"] and chain["crls_der"]}
    require(all((row["ark_sha256"].lower(), row["product"]) in packaged
                for row in snp.get("platforms", []) if row["key_type"] == "vcek"),
            "a VCEK row's product has no packaged ARK, ASK, CRL and VCEK")
    pins = load_pins()
    inputs = checked_inputs(inputs_directory)
    output.mkdir(parents=True, exist_ok=False)
    before = context_identity()
    head = run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    channel, linker, tools, std_identity = toolchain()
    with tarfile.open(fileobj=io.BytesIO(inputs[Path(pins["zig"]["url"]).name]), mode="r:xz") as archive:
        archive.extractall(output / "zig", filter="data")
    zig = output / "zig" / f"zig-x86_64-linux-{pins['zig']['version']}" / "zig"
    require(run([zig, "version"], capture_output=True, text=True).stdout.strip() == pins["zig"]["version"], "unexpected zig version")
    compiler, archiver = output / "zig-cc", output / "zig-ar"
    # cc-rs passes --target=<Rust triple>; zig takes its own target name.
    compiler.write_text("#!/bin/sh\nfor argument; do\n  shift\n  case $argument in --target=*) ;; *) set -- \"$@\" \"$argument\" ;; esac\n"
                        f"done\nexec {shlex.quote(str(zig))} cc -target {ZIG_TARGET} \"$@\"\n")
    archiver.write_text(f"#!/bin/sh\nexec {shlex.quote(str(zig))} ar \"$@\"\n")
    compiler.chmod(0o755)
    archiver.chmod(0o755)
    staged_bundle = output / "bundle.json"
    staged_bundle.write_bytes(bundle_bytes)
    env = os.environ.copy()
    require(not any(env.get(key) for key in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CFLAGS", "CARGO_BUILD_RUSTFLAGS"]),
            "external compiler flags are not release inputs")
    env.update({"CARGO_TARGET_DIR": str(output / "cargo-target"), "RUSTUP_TOOLCHAIN": channel, "CARGO_INCREMENTAL": "0",
                "CC_aarch64_unknown_linux_musl": str(compiler), "AR_aarch64_unknown_linux_musl": str(archiver),
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER": str(linker),
                "ZIG_GLOBAL_CACHE_DIR": str(output / "zig-cache"), "ZIG_LOCAL_CACHE_DIR": str(output / "zig-cache"),
                "TEE_DEPLOY_BUNDLE": str(staged_bundle)})
    cargo_home = Path(env.get("CARGO_HOME") or Path.home() / ".cargo")
    mappings = [(REPO, "/build/source"), (output, "/build/output"), (cargo_home, "/build/cargo")]
    env["RUSTFLAGS"] = " ".join(f"--remap-path-prefix={source}={target}" for source, target in mappings)
    env["CFLAGS"] = " ".join(f"-ffile-prefix-map={source}={target}" for source, target in mappings)
    run(CARGO_BUILD + (["--features", "test-certificates"] if test_certificates else []), cwd=REPO, env=env)
    release = output / "cargo-target" / TARGET / "release"
    module = (release / "tee-deploy").read_bytes()
    parent = (release / "tee-deploy-parent").read_bytes()
    checked_static_elf(module, test_certificates)
    checked_static_elf(parent, test_certificates)
    kernel = inputs["Image"]
    cmdline = inputs["cmdline"].decode().strip().encode()
    ramdisks = [bootstrap_ramdisk(inputs["init"], inputs["nsm.ko"], epoch), customer_ramdisk(module, epoch)]
    metadata_section = metadata(inputs["Image.config"], epoch)
    image = eif(kernel, cmdline, metadata_section, ramdisks)
    measurements = pcrs(kernel, cmdline, ramdisks)
    require(context_identity() == before, "source inputs changed during the build")
    (output / "tee-deploy.eif").write_bytes(image)
    (output / "tee-deploy-parent").write_bytes(parent)
    (output / "tee-deploy-parent").chmod(0o755)
    # The module signs DeployCert with SHA-256 of the 48-byte PCR0 it reads from the NSM.
    module_release_id = sha256(bytes.fromhex(measurements["PCR0"]))
    release_record = {
        "form": "nitro-eif", "eif_sha256": sha256(image), "eif_bytes": len(image),
        "hash_algorithm": "SHA384", "pcrs": measurements, "module_release_id": module_release_id,
        "source_date_epoch": epoch,
        "source": {"head": head, "context_sha256": before, "cargo_lock_sha256": sha256((REPO / "Cargo.lock").read_bytes()),
                   "rust_toolchain": channel, "target": TARGET, "rust_std_sha256": std_identity},
        "build_tools": tools,
        "bundle": {"sha256": sha256(bundle_bytes), "bytes": len(bundle_bytes)},
        "module": {"sha256": sha256(module), "bytes": len(module)},
        "parent": {"sha256": sha256(parent), "bytes": len(parent)},
        "nitro_cli": pins["nitro_cli"], "zig": pins["zig"],
        "kernel": {"sha256": sha256(kernel), "bytes": len(kernel)}, "cmdline": cmdline.decode(),
        "metadata_sha256": sha256(metadata_section), "default_memory_bytes": DEFAULT_MEMORY, "default_cpus": DEFAULT_CPUS,
        "ramdisks": [{"sha256": sha256(ramdisk), "bytes": len(ramdisk)} for ramdisk in ramdisks],
        "cpio": {"format": "newc", "compression": None, "entry_order": "lexicographic", "uid": 0, "gid": 0,
                 "mtime": epoch, "alignment": 4, "block_size": 512},
    }
    if test_certificates:
        release_record["test_build"] = True  # technical section 8.1: a test build is never a release
    if purchase_guard:
        release_record["test_purchase_guard"] = True
    write_json(output / "release.json", release_record)
    print(f"PCR0={measurements['PCR0']} module_release_id={module_release_id} eif_sha256={sha256(image)} bytes={len(image)}")


def check_network_files(bundle):
    """Refuses a bundle whose verifier executables or daughter manifests differ from what its network records."""
    sys.path.insert(0, str(REPO / "deploy"))
    import network_files
    network_files.check_bundle(json.loads(bundle.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", type=Path, help="download the pinned inputs into a new directory, then exit")
    parser.add_argument("--inputs", type=Path, help="directory holding the pinned inputs")
    parser.add_argument("--bundle", type=Path, help="module bundle JSON packaged into the image")
    parser.add_argument("--output", type=Path, help="new absolute output directory")
    parser.add_argument("--test-certificates", action="store_true", help="test build for release-candidate runs, never a "
                        "release: the module has the test chain")
    args = parser.parse_args()
    if args.fetch:
        download_inputs(args.fetch)
    else:
        require(all([args.inputs, args.bundle, args.output]), "--inputs, --bundle and --output are required")
        check_network_files(args.bundle)
        build(args.inputs.resolve(), args.bundle.resolve(), args.output, test_certificates=args.test_certificates)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError, tarfile.TarError) as error:
        print(f"Nitro build failed: {error}", file=sys.stderr)
        sys.exit(1)
