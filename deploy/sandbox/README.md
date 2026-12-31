# Daughter workload rootfs

`Dockerfile` composes the untrusted workload root filesystem that the sandbox
supervisor runs read-only in gVisor (GOSH Sandbox §1, Interfaces §5):

- `/usr/bin/envd`: envd built from the pinned E2B runtime source with the
  `-socket` overlay in `vendor/e2b-envd` (see its `PROVENANCE.md`);
- the fixed workload users `user` and `user1` (uid = gid 1000 and 1001, homes
  `/home/<name>`), `/bin/sh` for envd's process wrapper,
  `bash` for the SDK command operation and the base image's `su`, which starts
  each user's own envd as that user;
- `/tmp` is the base image's empty directory, on which gVisor mounts its own
  memory-backed tmpfs, bounded by the sandbox's memory limit (the profile's RAM and
  workspace quota together); the launcher creates
  each user's private home in the fresh workspace at start; `/run/envd` is the mount point of envd's
  socket directory and `/run/envd-<name>` that of the socket directory of each
  user's own envd, which serves that user's file operations as that user;
- `/etc/resolv.conf` is a symlink to `/home/.resolv.conf`: the launcher writes
  the default public resolver there, owned by `user`, so the customer selects
  another resolver by ordinary workload configuration; the egress filters
  actual destinations, never names.

The users separate Linux processes and files of different workloads of one lease
by uid and private homes. They are not separate application principals: the
renter's one access token may act as either user.

`SOURCE_DATE_EPOCH=<release time> deploy/sandbox/build.sh /absolute/rootfs.tar /absolute/inputs-dir`
first fetches every build input into `inputs-dir` (the envd source at the
pinned commit, its Go modules verified against `go.sum`, the Alpine packages
pinned by SHA-256) and retains it as the build evidence. It then builds from
that retained copy only, without network, writes one canonical tar and prints
its SHA-256, the Session `artifacts.rootfs_sha256` input. Extract it as the
launcher's `rootfs`. The Dockerfile frontend, the Go toolchain image and the
Alpine base image are pinned by digest.

## Release a Sandbox on a network

The steps have one order, and no step needs the output of a later one. "Owner"
is the GOSH owner with its two multisig custodians; only their keys sign the
calls of the market's code contract and order contract.

| Step | Command | Signed by, cost |
|---|---|---|
| 1. Daughter image | `deploy/uki/daughter.sh` | — |
| 2. Its verification rows | `tests/hardware/policy/policy.py uki --vcpus N` | — |
| 3. `network-release.json` | `release network` | — |
| 4. Miner image that buys this daughter | `deploy/uki/build.py --seller-network` with `sandbox.json` and `network-release.json` ([files](../uki/README.md#tool-contract)) | — |
| 5. `daughter-manifest.json` and `admission.json` | `release manifest`; `vlek_miner_release` is the release of step 4 | — |
| 6. Module image | `deploy/nitro/build.py`; the bundle's `releases` hold step 4 and its `daughters` step 5 | — |
| 7. Admission of the module, its miner and its adapters | `sandbox_shellnet.py admit` | owner |
| 8. Module start, owner binding, registration, and the delivery of the console key of each provider | [module README](../nitro/README.md) | module operator |
| 9. Hosting entry | `sandbox_shellnet.py hosting` | owner |
| 10. Daughter release | `sandbox_shellnet.py add-daughter` | owner |
| 11. Its order contract | `sandbox_shellnet.py allow-order` | owner |
| 12. Miner of step 4 through the module | an ordinary `miner.order.order` | seller's wallet: the price of the ordinary hosting entry |
| 13. Seller's service contract | `sell_on_network CONFIG sandbox-service FUNDING` | seller's wallet: FUNDING, of which the network takes 10 SHELL for a new account; one call |
| 14. The service's configuration | `sell_on_network CONFIG sandbox VCPU,RAM_MIB,DISK_MIB PRICE SLOTS` | seller's wallet: one call |
| 15. A rental | `rent_on_network CONFIG run COMMAND` | customer's wallet: the rent and `native_fees` |

`release` is `cargo run --manifest-path crates/sandbox-records/Cargo.toml
--example release --`, `sell_on_network` an example of `crates/tee-seller-client`
and `rent_on_network` one of `crates/sandbox-client`; the first lines of each
file describe its inputs. `contracts/sandbox_shellnet.py --help` lists the
options of the owner's calls. Each call of the owner takes two external messages,
which the custodian wallets pay, and the fuel of the multisig's messages;
no call has a price of its own. A repeated command sends nothing that the chain
already shows.

Steps 1, 4 and 6 read the network first and refuse a packaged file that differs from what it
records: a verifier executable with other code than the network's verifier account, or the
manifest of a daughter release that the network admitted with another one
([UKI](../uki/README.md#tool-contract), [module](../nitro/README.md)).

The `adapter` of steps 5 and 7 and the `api_manifest` of step 5 belong to the
console plugin. For VPSBG they are the artifact that
[its API manifest](../../crates/tee-deploy-vpsbg/API.md#adapter-artifact) names and
that manifest itself. The module refuses a bundle with another adapter when it
starts.

The `snapshot_hash` of the daughter manifest is the commitment of the GOSH L1
snapshot that holds the daughter's source (GOSH Sandbox Interfaces, section 3). A
test network without such a snapshot uses `source.context_sha256` of the
daughter's `release.json` from step 1 instead: the digest of the source files of
that build, which is not a commitment on a chain. A market release needs the real one.

The contracts `sandbox-order` and `sandbox-service` are published once for each
network. `release network` takes the network's list of published contracts and
refuses a build that differs from it.

A server of a daughter is always a new one: the module names it after the order.
A provider whose plan names an existing server therefore cannot host daughters.
Package a second provider of the same plugin with its own plan, hosting entry and
console key, for example:

```json
{"v": 1, "profiles": {
  "vpsbg": {"plugin": "vpsbg", "origins": {"api": "https://api.vpsbg.eu"},
            "params": {"plan": {"name": "miner", "plan": "PLAN", "billing_cycle": "1", "image_id": 1}}},
  "vpsbg-sandbox": {"plugin": "vpsbg", "origins": {"api": "https://api.vpsbg.eu"},
            "params": {"plan": {"name": "sandbox", "plan": "PLAN", "billing_cycle": "1", "image_id": 1}}}}}
```

The `provider` of step 5, the name of the hosting entry and the target of the
console key are then `vpsbg-sandbox`. The vCPU count of its plan must be that of
the rows of step 2. `hosting` adds its entry and leaves the others as they are.
