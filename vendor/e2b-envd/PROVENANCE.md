# envd: serve only a Unix socket

Upstream: <https://github.com/e2b-dev/runtime/tree/f32ee8a2a50052f32e3632ceb451111a98dd5104>,
`packages/envd` (declares version 0.8.0), pinned by GOSH Sandbox Interfaces §5.
`LICENSE` is the upstream Apache-2.0 license (blob
`ec47fef19f779f6b0e7d0073035cb727baf73c7a`); the overlaid files keep it.

Interfaces §5 maps the trusted gateway to a private untrusted envd and exposes
no port forwarding; GOSH Sandbox §1 gives the workload no network. This
overlay adds the `-socket <path>` flag. When it is set, envd listens only on
that Unix socket and starts no TCP listener, port scanner or port forwarder;
`/upgrade` exports no forwarded ports. It does not remove an existing file at
the path: the launcher gives envd an empty socket directory for each lease.
Without the flag envd behaves exactly as upstream.
Each changed upstream file starts with a line that states the change.

| File | Upstream blob | SHA-256 here |
|---|---|---|
| `packages/envd/main.go` | `701bf0e6df0e68a962dd8d4a9b5cde2a63d05810` | `3660e05dd8be02cbbcd27904ce0db546fdabc690295d5ab833e981a922536cbe` |
| `packages/envd/socket_test.go` | new | `835731fe35c20a523e3a3da40680f318bc9a4349dd11d17ceb036b95bf52b0fe` |
| `go.work.sum` | new | `68513a8f3f2c74f8c1b2da685eb25ff754f1f7485485e1ee0a8472a6134abdd5` |

Upstream does not track `go.work.sum` (its `.gitignore` lists it), so the workspace build
checks the `go.mod` files that no `go.sum` lists against the checksum database. The file
here holds exactly those hashes: `go list -deps .` in `packages/envd` of the overlaid
checkout, with the Go image of `deploy/sandbox/Dockerfile` and the default checksum
database, writes it. With it the offline build verifies every module it reads.

Overlay: check out the upstream commit and copy `packages/` and `go.work.sum` from this
directory over the checkout root (`deploy/sandbox/Dockerfile` does this). Build
from `packages/envd` with Go 1.26.6 (`go.mod`) as upstream's `make build`:
`CGO_ENABLED=0 go build -trimpath -buildvcs=false -a -ldflags "-X=main.commitSHA=<commit> -s -w -buildid="`.
`go test .` in `packages/envd` runs the socket test; it fails to build on the
unmodified upstream files.
