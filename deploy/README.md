# Building and preparing a release

The `Dockerfile` builds `x86_64-unknown-linux-musl` with `--release --locked`.
The final `FROM scratch` contains only `/tee-miner` and
`/etc/tee-miner/profiles.json`. The OpenRouter profile is a snapshot of the example in §1 [OpenRouter_Plugin.md](../specs/plugins/OpenRouter_Plugin.md), which
still has to be confirmed with live responses before a release. There are no dummy profiles here.

The repository pins the official `docker.io/library/rust:1.98.0-alpine` builder in
[`builder.json`](builder.json). The selected digest is the `linux/amd64` manifest from
that tag's [official registry index](https://registry-1.docker.io/v2/library/rust/manifests/1.98.0-alpine); the index digest and source tag are recorded in
the same file as provenance. This selects the platform manifest directly, rather
than relying on platform selection from the index. The tag is provenance only:
builds use the immutable manifest digest. The exact version must match
`rust-toolchain.toml`. `RUST_IMAGE` may be omitted or equal this pin; any other value
is rejected before Docker is called. Updating the builder requires a repository change.

Set the timestamp of the sources. The commands below create local OCI archives;
they publish nothing:

```sh
# $SCRATCH is the task's scratch directory outside the repository.
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
deploy/build.sh "$SCRATCH/teeminer-build-1.tar"
deploy/build.sh "$SCRATCH/teeminer-build-2.tar"
cmp "$SCRATCH/teeminer-build-1.tar.metadata.json" "$SCRATCH/teeminer-build-2.tar.metadata.json"
```

BuildKit uses `rewrite-timestamp=true`, without the provenance/SBOM that
would change the digest themselves. The two builds run with `--no-cache`. The helper checks the contents
of the image, the absence of a dynamic interpreter and of test markers, and saves
the digest of the image, of the binary and of the profiles to the adjacent `.metadata.json`,
along with the selected builder pin and its SHA-256. A match of two
local builds is local evidence; an independent third-party rebuild
remains a separate release check.

The opt-in automated comparison runs the same two real `--no-cache` builds from a
clean committed checkout, preserves both OCI archives, metadata and logs under a
fresh directory in `IMAGE_RELEASE_SCRATCH`, and compares their image digests and
`compose_hash` values through `release.py`. It uses one fixed digest-pinned external
reference tool image; it does not build or qualify the seller program image, which
is not implemented yet.

Run this only on a host with working Docker Buildx and a preconfigured BuildKit
builder under the operator's resource limits. For the shared build pod, reserve
CPUs 41-43 for a BuildKit worker that exposes only those three CPUs to build
processes, and retain more than 45 GiB free output space before launching. Cargo
uses the CPUs visible inside that worker for its default job count; setting
`CARGO_BUILD_JOBS` on the Docker client is not passed into this Dockerfile. Verify
the worker's CPU visibility before qualification. Process affinity on the Docker
client alone does not constrain the BuildKit worker. No Docker daemon or nested Docker is
started by this test. Set `DOCKER_CONFIG` and `BUILDX_CONFIG` explicitly when the
selected builder's client configuration requires them; only Docker routing,
Buildx configuration, offline Cargo inputs and temporary-directory environment
are passed to the build subprocess.

```sh
# Select an existing resource-limited BuildKit builder; use the actual tool digest.
export BUILDX_BUILDER='<configured-builder>'
export IMAGE_RELEASE_SCRATCH="$SCRATCH"
export IMAGE_RELEASE_TOOL_IMAGE="$TOOL_IMAGE"
IMAGE_RELEASE_E2E=1 python3 deploy/test_image_release.py \
  IndependentReleaseImages.test_two_clean_builds_have_identical_image_digest_and_compose_hash
```

This real two-build gate remains unqualified on the current shared pod: its Docker
CLI has no Buildx command and `/var/run/docker.sock` is absent. The fast builder-rejection and
OCI inspection tests do not establish image reproducibility. Matching local
rebuilds also do not establish third-party or hardware acceptance.

For a build without a network, `CARGO_INPUTS=/absolute/cargo-inputs` can be passed.
The directory contains `vendor/`, created by `cargo vendor --locked --offline
--versioned-dirs`, and its `config.toml` with `directory = "/cargo-inputs/vendor"`.
The helper mounts these inputs only into the builder, sets `--network=none` and
`cargo --offline`, checks that the inputs are unchanged and records their SHA-256 in the
metadata. Secrets and Cargo credentials are not copied into this directory.
The compiler version is checked against `rust-toolchain.toml`; the `cargo` and `rustc` installed in the builder
are run with this exact version, without downloading the development components
`clippy` and `rustfmt`, which a release build does not need.

Substituting the **actual** digests of the finished miner and tool images, create
the measured bytes of `app-compose.json`:

```sh
python3 deploy/release.py create \
  --miner-image "$MINER_IMAGE" \
  --tool "reference=$TOOL_IMAGE" \
  --output "$SCRATCH/teeminer-app-compose.json"
python3 deploy/release.py validate "$SCRATCH/teeminer-app-compose.json"
```

`reference` is the reference test tool for hardware acceptance from
[`tests/hardware/reference-tool/`](../tests/hardware/reference-tool/README.md).
It integrates no seller program.
Up to eight `--tool ID=IMAGE` can be passed. The helper prints the SHA-256 of the exact
bytes of the file as `compose_hash`. The inner `docker_compose_file` uses
canonical JSON, a valid subset of YAML for Docker Compose.
The validation intentionally accepts only this minimal schema.

The manifest pins `key_provider: none`, an ephemeral disk, and the absence of a gateway,
of public logs and of the host environment. Images are accepted only by digest,
`restart` equals `no`; only the miner gets the dstack socket. Each tool
gets a separate volume; host paths, the Docker socket and extra privileges are
rejected. Restrict port 8700 to the operator network. Other host mounts,
environment variables and file secrets are not needed.

Before a release the following are needed: the exact pinned dstack OS version and its allowed
`os_image_hash`, the measured bytes of this manifest, the real tool images,
a live confirmation of the profile and a check of the evidence/`compose_hash` on TDX.
A local build or a dummy stand does not confirm this.
