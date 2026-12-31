"""Retain a platform-selected source projection for offline SDK qualification."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tomllib


def project(root, output, platform, stub_export=False, *, test_policy=True):
    root, output = Path(root).resolve(), Path(output).resolve()
    if platform not in ("snp", "tdx", "nitro"):
        raise ValueError("unknown verifier platform")
    if output.exists() or output.is_relative_to(root):
        raise ValueError("projection must be a new directory outside the source tree")
    output.mkdir(parents=True)
    exclude = shutil.ignore_patterns("target", ".git", "__pycache__", "config.json")
    for name in ("crates", "vendor", "tests"):
        shutil.copytree(root / name, output / name, ignore=exclude)
    contract = Path("contracts/tee-verifier")
    for path in (contract, *(Path("contracts") / name for name in
                              ("common", "miner-order", "mining_root", "mining-vote", "wallet"))):
        shutil.copytree(root / path, output / path, ignore=exclude)
    shutil.copy2(root / "Cargo.toml", output / "Cargo.toml")
    # The projection builds the verifier, so it starts from the verifier's committed lock.
    shutil.copy2(root / contract / "Cargo.lock", output / "Cargo.lock")
    before = {path.relative_to(output).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in output.rglob("*") if path.is_file()}
    deltas = {}

    def replace(relative, text):
        path = output / relative
        original = path.read_text()
        path.write_text(text)
        deltas[str(relative)] = "".join(difflib.unified_diff(
            original.splitlines(True), text.splitlines(True),
            fromfile="original/" + str(relative), tofile="projected/" + str(relative)))

    manifest = output / contract / "Cargo.toml"
    text = manifest.read_text()
    profile = text[text.index("[profile.release]"):text.index("[profile.acceptance]")]
    selected = [platform] + (["test-policy"] if test_policy else [])
    text = text.removeprefix("[workspace]\n")
    text = text.replace("default = []", "default = " + json.dumps(selected), 1)
    text = re.sub(r"(?ms)^\[patch\.crates-io\]\n.*?(?=^\[profile\.)", "", text)
    text = re.sub(r"(?ms)^\[profile\.release\]\n.*?(?=^\[profile\.|\Z)", "", text)
    replace(contract / "Cargo.toml", text)
    workspace = (output / "Cargo.toml").read_text()
    workspace = re.sub(r"members\s*=\s*\[.*?\]", 'members = ["contracts/tee-verifier", "crates/tee-miner-verifier", "crates/tee-miner-verifier-avm"]', workspace, count=1, flags=re.S)
    workspace = re.sub(r"(?ms)^\[profile\.release\]\n.*?(?=^\[|\Z)", profile, workspace, count=1)
    workspace += '\n[profile.acceptance]\ninherits = "dev"\nopt-level = 3\ndebug = 0\n'
    replace(Path("Cargo.toml"), workspace)
    if stub_export:
        path = output / contract / "src/lib.rs"
        text = path.read_text()
        if "MessageOutput::failure(1999)" not in text or "export_message_contract!" in text:
            raise ValueError("stub export projection requires the unchanged acceptance stub")
        replace(contract / "src/lib.rs", text + '\navm_contract_sdk::export_message_contract!(TeeVerifier);\n')
        recipe = output / contract / "avm-contract.toml"
        if not recipe.exists():
            shutil.copyfile(root / contract / "tests/runtime/avm-contract.toml.in", recipe)
    after = {path.relative_to(output).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
             for path in output.rglob("*") if path.is_file()}
    receipt = {"kind": "market-verifier-platform-projection-v1", "platform": platform,
               "test_policy": test_policy, "stub_export": stub_export,
               "head": subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(),
               "source_files": before, "projected_files": after, "deltas": deltas,
               "manifest": str(contract / "Cargo.toml")}
    (output / "projection-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return manifest


def check_lock(lock, committed):
    """`cargo update --workspace --offline` derives a projection's Cargo.lock from a committed lock and
    keeps its versions, but it would lock a package that the committed lock lacks at the newest
    version in the Cargo cache. So the derived lock may hold no registry or Git package that the
    committed one does not."""
    def packages(path):
        return {(package["name"], package["version"], package["source"], package.get("checksum"))
                for package in tomllib.loads(Path(path).read_text()).get("package", []) if "source" in package}
    added = packages(lock) - packages(committed)
    if added:
        raise SystemExit(f"{lock} locks packages that {committed} does not: {sorted(added)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--platform", choices=("snp", "tdx", "nitro"))
    parser.add_argument("--stub-export", action="store_true")
    parser.add_argument("--production-policy", action="store_true",
                        help="select the fixed production policy for the ordinary release build")
    parser.add_argument("--check-lock", nargs=2, type=Path, metavar=("LOCK", "COMMITTED"),
                        help="instead of projecting, check a derived lock against its committed lock")
    args = parser.parse_args()
    if args.check_lock:
        check_lock(*args.check_lock)
    elif args.source and args.output and args.platform:
        print(project(args.source, args.output, args.platform, args.stub_export,
                      test_policy=not args.production_policy))
    else:
        parser.error("--source, --output and --platform are required")
