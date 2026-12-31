# TEE miner: technical description of the program

**Current qualification scope (owner decisions, 2026-12-07 to 2026-12-11).** The classical SNP/Nitro base release and its selected actual providers are the current target. TDX qualification, common PQ migration and developer §9 extensions are deferred; retain their designs, not current acceptance claims. Provider research is not an admission list. Actual evidence, production policy, launch authority and released native interface qualification remain required. Fixed tariffs under M G6 are permitted once for real operations; they do not justify a separate reserve or ledger.

**Native authority, finality and funding (owner decision 2026-12-09).** Apply M §5's Native chain authority and Native reserves and finality rules to this document. The application consumes authenticated finalized native facts and the AVM-prescribed deterministic execution snapshot, not an independently reconstructed payment, replay or finality protocol. Only native-required execution/storage funding, explicitly required business amounts, and approved fixed M G6 tariffs for their real operations remain; count each once. A non-final native result is awaited through the existing native interface; it never becomes a failure by timeout or silence. No ordinary-transfer receipt ledger, arbitrary contingency amount, or duplicate native guarantee is an application requirement.

For §13/15/21/22 native financial and deployment observations follow M G6/G8/G11/P19/D3. Keep the actual certificate, application authorization and external provider operation identities where required; read the actual native outcome rather than retain parallel payment/retry status. Native funding is not inferred from resource/receipt memory reservation: local finite CVM work/receipt capacity is a separate actual resource requirement.

*Revised 6 November 2026. Complements the [miner overview](TEE_Miner_Specification.md), referred to below as the overview.*

The overview defines what the miner does and why. This document describes the program's interfaces, formats and behavior. The seller program and the buyer client send their messages through the network nodes named in their network settings and read the contracts' events from a Block Manager of the network (`TEE_Market.md` introduction, section 3.1); they trust the AVM SDK and its own checks (§13). The releases that GOSH publishes there are also what a miner may hand its keys to (§6.2). On questions of the miner's design, this document governs.

What follows is the target behavior of the release.

## 1. Purpose and scope

`tee-miner` is one process inside a confidential virtual machine (CVM) of one of two forms (overview §4): in a separate dstack container CVM on Intel TDX or AMD SEV-SNP, or in a UKI image on a provider's SEV-SNP VM with measured boot, where there is no dstack. The platform provides the attestation, either dstack or `/dev/sev-guest`; only the attestation source depends on it (§7.1), and the rest of the miner code is the same. The miner:

1. accepts from the operator the providers' credentials and the data for the seller programs; they are encrypted to the miner key and signed with the operator key;
2. at the request of a seller program, performs inference at the provider over TLS from inside the TEE and hands the provider's response to the seller program, with every whole occurrence of a secret of the session replaced by `[REDACTED]` (§11.2, rule 2). The miner does not buy tokens in advance;
3. signs a receipt for every request to the provider;
4. issues a certificate for every accepted request: a completed response, a probe or a refusal (§12.3). In a deal it signs lists of certified results (§10.8). Probes use only selected pairs with a live P8 claim under §10.9;
5. issues a signed usage statement, the provider's data about the spend of the working key;
6. attests its keys through the platform: dstack or `/dev/sev-guest`.

One miner process serves at the same time the requests of all seller programs, models and providers (§10.6, "Concurrency"). A separate CVM per deal or per provider is not needed.

**Providers use the shared OpenAI-compatible adapter (§11).** Any operator-selected compatible public HTTPS endpoint can be configured at runtime; there is no provider/model whitelist or per-provider binary. Only genuinely different protocols or required upstream security evidence justify a separate measured adapter.

The miner API is the same for all providers. The request and response bodies use the native format of the provider of the profile. The miner does not translate formats; the hashes of the received request and of the returned response are recorded in the receipt (§12.2). If the provider encrypts the response to a request key, the seller program receives the bytes after the plugin has decrypted them.

The miner does not know marketplaces: for it the context is 32 opaque bytes. It does not access the blockchain, writes to disk only its sealed state (§6.1), does not run models, does not track the registration term and does not provide an interactive command shell. The core verifies no foreign attestation except that of the other instance in a handoff (§6.2) and the provider's evidence for a protected request (`GOSH_Sandbox_Extensions.md` X6.1); any other TEE evidence of a provider is verified only by that provider's plugin (§11.2, rule 5).

| Term | Meaning |
|---|---|
| Operator | The owner of the miner who started the CVM; works outside the TEE through the operator API (§9) |
| Seller program | A program from the same release (called `tool` in the API); works through the seller program API (§10) |
| Profile | Owner-authorized exact canonical endpoint and measured adapter's live credential/discovered models (§4); no on-chain descriptor |
| Plugin | An implementation of the provider interface compiled into the miner (§11) |
| Canonical model | The string model id in the release (§4) |
| Context | 32 bytes from the seller program to which a request belongs (§12.3, §13) |
| Session | The working credentials and the profile state obtained by the plugin at activation |

In the market examples the spot order book ("the book") lists the sellers' offers and the buyer client chooses one offer by seller wallet and provider id (`TEE_Market.md` C1); one stream contract per session of a buyer with one seller and one provider holds the deal terms, takes its money through the book with the order and each top-up, and pays the seller by signed list. The miner itself is not tied to this market.

## 2. Reused components

| Component | What we take | What we therefore do not write |
|---|---|---|
| dstack OS and guest agent [1–4, 7] | A CVM on TDX, measured boot, measurement of `app-compose.json`, an encrypted disk, `/v1/Attest` | bootloader, measurements, disk encryption, quote retrieval |
| `dstack-sdk` 0.6, `DstackClientV1` [6] | the `attest` call through `/var/run/dstack.sock` | guest agent client |
| `dstack-verifier` [5] | the operator's off-chain verification of evidence | parsing of the quote, the event log and the OS image |
| Docker Compose, dstack runner | containers, volumes, ports | process supervisor |
| `sev` 8, `firmware::guest::Firmware` [21] | `SNP_GET_REPORT` through `/dev/sev-guest` on the provider's CVM for the miner's own report of §6.1; the attestation requests `SNP_GET_EXT_REPORT` itself (§7.1) | guest driver client |
| `ukify` (systemd ≥ 255) and systemd-stub [25] | building a UKI from the kernel, initrd and command line | UKI loader |
| `sev-snp-measure` [24] | computing the expected `MEASUREMENT` from the provider's firmware, the UKI and the launch parameters | SNP launch measurement model |
| tokio, axum 0.8 (hyper), tower-http | HTTP servers on TCP and a unix socket, panic catching | HTTP server |
| reqwest 0.12, rustls, webpki-roots | HTTPS to the provider; the Mozilla roots are compiled into the binary; the connection certificate for the plugin (`tls_info`) [20] | TLS and the root store |
| ed25519-dalek 2 | the miner's signatures and verification of the operator's signature | signatures |
| hpke (RFC 9180) [12] | decryption of the operator's secrets | the encryption scheme |
| eventsource-stream | SSE parsing in the plugins | SSE parser |
| json-patch, the `merge` function (RFC 7396) [14] | the profile's `request_overrides` | JSON editing |
| serde_json (`RawValue`), sha2, base64, hex, zeroize, async-trait | JSON without re-serialization, hashes, encodings, zeroing of secrets, the asynchronous plugin interface | — |

The versions are fixed by the release's `Cargo.lock`.

## 3. Release and CVM composition

### 3.1 Release

A release has one of two forms (overview §4).

**dstack CVM** — three parts:
- the dstack OS version; the permitted `os_image_hash` values are given in the release record;
- the exact bytes of `app-compose.json`: `release_id = compose_hash = SHA-256(bytes)`. This is the same value that dstack measures at boot and that `dstack-verifier` returns in `app_info.compose_hash` [1, 5];
- the container images that the compose file references by digest. Therefore `compose_hash` also pins their content: the miner code, the shared protocol adapters and tools.

**UKI for a provider CVM with measured boot** (§3.5) — one file: the kernel, an initrd with the init, the miner, the seller programs and shared adapters, and the command line; `release_id = SHA-256(UKI bytes)`. The release record contains the expected measurements, one for each pair "published provider firmware, launch parameters" (§7.3).

A change to measured executable code, a genuinely new measured protocol adapter or TLS rules requires a new release and registration (overview §4, §7). Adding/removing an ordinary compatible provider/model under the existing measured adapter and authenticated owner grant does not require either (§4/11.3).

**One canonical image per release.**

Every owner uses the same canonical UKI bytes and SHA-256 for a given release.
Owner keys, network and contract identifiers, credentials and other instance
data are supplied through the running miner's API. They must not be inserted
into owner-specific images, boot scripts, kernel command lines or executable
configuration. Code, shared protocol adapters and tools remain measured release inputs. Owner endpoint grants and actual model discovery are runtime data, not a reason to rebuild the image. Changing executable code still produces a new release.

The trusted release policy associates the release with approved launch
measurements. Different approved firmware and VM configurations can produce
different measurements for the same UKI. The miner obtains platform evidence
inside the confidential VM; a verifier independently authenticates the evidence,
checks policy and measurement, and verifies its challenge and instance-key
binding. A miner's self-reported file hash is not an alternative trust root.

### 3.2 `app-compose.json`

The file is normalized by the dstack rules: keys in alphabetical order, no spaces, UTF-8 without escaping [4]. The bytes are published together with the release, and `compose_hash` is computed over them without re-serialization.

| Field | Value | Why |
|---|---|---|
| `manifest_version` | `"3"` | needed for `requirements` [3] |
| `name` | `"tee-miner"` | — |
| `runner` | `"docker-compose"` | — |
| `docker_compose_file` | the YAML from §3.3 | the composition of the containers |
| `key_provider` | `"none"` | no KMS and no local key provider: the dstack application keys are random at every boot [7] |
| `requirements` | `{"ephemeral_data_disk": true}` | the guest formats the disk at every boot before the applications start [3, 7]; together with `key_provider: none`, nothing survives a reboot |
| `gateway_enabled` | `false` | dstack-gateway is not used |
| `public_logs`, `public_sysinfo`, `public_tcbinfo` | `false` | the guest agent's external port exposes neither logs nor system information; these switches are measured, and the host does not change them [2] |
| `allowed_envs` | `[]` | the host passes no environment variables |

The other fields have the dstack default values; `init_script` is absent.

### 3.3 `docker_compose_file`

```yaml
services:
  miner:
    image: <registry>/tee-miner@sha256:<digest>
    command: ["--tool", "seller"]
    ports: ["8700:8700"]
    volumes:
      - /var/run/dstack.sock:/var/run/dstack.sock
      - tool-seller:/run/miner/seller
    restart: "no"
  seller:
    image: <registry>/seller@sha256:<digest>
    cap_add: ["SYS_TIME"]
    ports: ["8701:8701"]
    volumes:
      - tool-seller:/run/miner
    restart: "no"
volumes:
  tool-seller: {}
```

Mandatory rules; at release acceptance they are checked automatically (§18):
1. **Only `miner` mounts `/var/run/dstack.sock`.** A process with access to the socket obtains an attestation with any `report_data`. According to the dstack documentation, such a process can also issue itself a guest API token with any scope [2]. A seller program with this socket would forge the miner's keys.
2. Each seller program has its own volume `tool-<id>`: the miner mounts it at `/run/miner/<id>`, the seller program at `/run/miner`. There are no other shared volumes.
3. Nobody mounts `/var/run/docker.sock` or host paths. `privileged`, `cap_add` other than `SYS_TIME` for the seller program `seller`, `devices`, `pid: host`, `ipc: host`, `network_mode: host`, `security_opt`, `environment` and `env_file` are forbidden.
4. Images are specified only by digest.
5. `restart: "no"`. A dstack miner has no sealing (§6.1), so a restart of the miner means new keys (§6) and must not pass unnoticed: the operator restarts the whole CVM.

### 3.4 The miner image and launch

- The production image is built FROM scratch with the measured static miner binary, compiled shared adapter and embedded TLS roots; no production provider/model catalogue or file-based custom certificate store. Test profiles are excluded from production authority.
- The provider plugins are compiled into the binary (§11.3).
- The build is reproducible: `rust-toolchain.toml` with the exact version, `cargo build --release --locked`, `SOURCE_DATE_EPOCH`, BuildKit with `rewrite-timestamp=true`. An independent rebuild gives the same image digest.

Launch: `tee-miner [--port <port>] --tool <id> [--tool <id> ...]`. Tool IDs match `[a-z][a-z0-9-]{0,31}`, other than `miner`. `--port` is the port of the operator API from the launch data, public and untrusted; the miner does not read environment overrides. Paths remain fixed:

| What | Path |
|---|---|
| Operator API | TCP, the port of the launch data (`TEE_Miner_Providers.md`), else 8700 |
| API of seller program `<id>` | `/run/miner/<id>/miner.sock` (in the seller program's container, `/run/miner/miner.sock`) |
| guest agent dstack | `/var/run/dstack.sock` |
| SNP attestation device on the provider's CVM | `/dev/sev-guest` |
| production profiles | runtime authenticated owner provider_credential grants, actual TLS discovery (§4/9.4); profiles.json test-only |

Exit code 1 means a startup error, 0 means a stop on SIGTERM or the end of a completed handoff (§6.2).

The HTTPS listener serves every configured address family, not only IPv4. No additional environment variable, privileged miner mode or seller-program capability is introduced for it. UKI init keeps the existing miner UID, group removal and `no_new_privs`.

The canonical container release publishes exactly `8700:8700` for the miner. The seller program publishes its buyer endpoint on TCP `8701:8701`. The release generator and validator enforce both mappings. Providing reachability remains a prerequisite of the admitted launcher.

### 3.5 UKI for a provider CVM with measured boot

The provider starts the SEV-SNP VM itself, and without measured boot `MEASUREMENT` covers only its firmware and the VMSA. With measured boot, the provider passes the UKI uploaded by the client as the kernel payload (`-kernel` with `kernel-hashes=on`): the hash of the whole UKI file enters `MEASUREMENT` together with the published firmware and the launch parameters, so the kernel, the initrd and the command line inside the UKI are measured in full [22, 23]. The VM disk is not part of the measurement; the release uses it only for the sealed state (§6.1).

- The UKI is built by `ukify` [25] from a pinned kernel (a distribution package pinned by hash), the initrd and the command line. The build is deterministic: identical inputs give identical UKI bytes and an identical measurement; `release_id = SHA-256(UKI bytes)`.
- The initrd is the root filesystem: the init, the static binary `/tee-miner`, the seller program binaries . If a seller program needs a root filesystem on disk, it is mounted only through dm-verity with `roothash` in the command line; there are no other mounts from disk. The initrd lies wholly in memory, and its size is limited by the memory of the plan.
- The init brings up the network from the `network-config` of the provider's cloud-init medium (NoCloud, label `cidata`); this and the port of the operator API in the launch data on the same medium are the only unmeasured inputs, and the guarantees do not depend on them (§8.1). It then starts the miner and the seller programs and nothing else. The image has no shell, getty, ssh or console login.
- `/dev/sev-guest` is accessible only to the miner user; the seller programs run under other users. This is the analogue of rule 1 of §3.3: a process with access to the device obtains a report with any `report_data`.
- The seller programs communicate with the miner only through `/run/miner/<id>/miner.sock`; the miner arguments and paths are as in §3.4.
- The expected measurements of the release are computed before publication from the published provider firmware, the UKI bytes and the launch parameters, with `sev-snp-measure --mode snp --vmm-type QEMU --ovmf <firmware> --kernel <UKI> --vcpus <N> --vcpu-type <generation>` [24], and are published together with the release; the number and the type of vCPUs enter the measurement, so each plan has one value for each admitted processor product, computed with the vCPU type the provider presents on hosts of that product (VPSBG: `EPYC-Turin` on Turin, `EPYC-Milan` on Milan). The same values are declared in the release's entry in the contract with the deployer and miner code (§7.3).
- The initrd holds the measured tool record `/etc/tee-miner/tools.json`: `{"tools":[…]}` with one or more records. A record has an `id` unique in the file and matching `[a-z][a-z0-9-]{0,31}`, other than `miner`, and may have an `argv`: a nonempty array of NUL-free strings that starts with `/tools/<id>`. For every record init creates `/run/miner/<id>` and passes `--tool <id>` to the miner; it starts a record's `argv` after the miner has created that record's socket, under uid and gid 1001 plus the record's index, with an empty environment; the `seller` record alone keeps the capability `CAP_SYS_TIME`, to set the guest clock (`TEE_Market.md` P13). When the file is not valid JSON, has no record, or a record breaks one of these rules, init stops with an error. The release's record is `{"tools":[{"id":"seller","argv":["/tools/seller"]}]}`: it starts the market seller program of §15, whose K1 inputs are fixed in the image (`TEE_Market.md` K1, §5.8).
- The VM's state disk holds the sealed state (§6.1). The candidates are the whole disks that the provider presents, on any bus, that are neither removable nor read-only, and are not the cloud-init medium. The init lists them once at the launch and hands them to the miner user; a disk that the provider presents later is not a candidate in this launch. The state disk is the candidate holding a slot that opens (§6.1), and among several, the one whose opening slot has the highest `seq`; when no candidate holds a slot that opens, it is the first candidate in the byte order of its kernel name, and the rules of §6.1 apply to that disk. Only the miner user can open the candidates, like `/dev/sev-guest`; they are read and written only as raw bytes and never mounted, and the miner writes only to the state disk. A restart with the same measurement restores that state; without it, a restart means new keys (§6).

## 4. Provider profiles

There is no inference-provider or model whitelist. The authenticated operator chooses any public HTTPS base URL for the implemented protocol and supplies their own credential through §9.4. The measured core validates the canonical URL, verifies its actual TLS connection and discovers the provider's models; the measured seller reads those actual nonsecret profile facts through existing status, uses seller/config and P8, and signs no offer until actual qualification. No Parameters provider/pair registry, native revision, provider-specific binary or extra approval service. deploy/profiles.json and local dummy/test endpoints remain test-only. No dynamically loaded executable. For ordinary owner-granted endpoints using the shared adapter, `region`, `data_policy` and `request_overrides` are absent (null); these fields exist only in test profiles or genuinely distinct measured adapters with defined semantics. They are not additional credential-grant fields or an admission mechanism.

**Canonical inference endpoint.** Exactly ASCII `https://` + lower-case public DNS hostname (IDNA A-labels; no IP literal, wildcard, trailing dot, userinfo, query or fragment) + optional `:` and decimal port 1..65535 without leading zero (omit default 443) + optional fixed base path, no trailing slash; root is empty. DNS labels 1..63 bytes, total DNS name <=253, labels start/end alphanumeric. Path is case-sensitive, slash-separated nonempty segments of ASCII unreserved characters [A-Za-z0-9._~-]; reject dot/dot-dot segments, percent escapes, backslashes, controls, whitespace and ambiguous encodings. Total exact URL 1..255 ASCII bytes, checked by the same measured/native parser; normalize in the owner client before signing, reject noncanonical wire values. The user-facing endpoint is this readable URL, e.g. https://api.openai.com/v1, https://api.x.ai/v1, https://openrouter.ai/api/v1. TLS authenticates the exact DNS host (WebPKI chain, SAN, validity, actual handshake), not the path, a brand or downstream computation; the measured adapter pins the exact path and port and never substitutes another endpoint. M G10 signs the exact URL; only bounded native index/event references use SHA-256 of these bytes. No raw certificate, SPKI or independent chosen provider ID is needed in ordinary Book offers; normal public certificate rotation preserves the endpoint. Keep seller's own attested TLS SPKI and X6 upstream proof separate. For standard OpenAI-compatible protocol, discover exact visible ASCII API model IDs (no whitespace or controls) over the authenticated endpoint, use that exact ID, cut by M K1 when it is longer than 128 bytes, as the market model (SHA-256 of its bytes for K1), and validate actual reported model against it or a documented authenticated provider-reported alias/version relation handled by the measured adapter. No owner-defined mislabeling/alias. Buyer-side model aliases and capability metadata are local preferences; don't invent missing metadata. Multiple endpoints and models coexist. Actual context_length comes from authenticated metadata, otherwise from the probe (§10.9), and the operator's positive bound under M P2 limits it; never exceed known actual limits. No global price/quota metadata requirement. Changing URL requires a fresh credential grant; no automatic reuse or redirect.

Capacity is not the number of providers or models. Each CVM has one market seller and one registered trading wallet; all its tools, offers and actual requests share one CVM-wide local resource limit C_local (§10.6/§18.8), never above 256 requests per available vCPU, independently of the live qualified limit of each provider/shared quota (§10.9, M P8). No static vCPU count or provider quota alone establishes C_local. The owner selects supported pairs and desired deal caps; the measured seller may allocate less. The sum of funded standing, unresolved sell, pending deployment and live deal reservations across every pair must not exceed the actual qualified concurrent capacity. The same constraint holds for each provider quota pool; when providers/accounts expose shared quota scope, combine it, not per API key. Ordinary API limits are not guaranteed reservations across machines; no claim of global cross-account quota uniqueness from bearer keys or probes. The seller must not treat a known shared quota as independent; if a separate share is known not to be available it cannot authorize another slot. A common provider key or account with an undisclosed shared quota across mutually independent CVMs cannot be deduplicated by this protocol; no universal guarantee of cross-wallet independent capacity. Handle loss of quota by withdrawing and refusing excess new work, while preserving original settlement. No new quota oracle/registry. One funded slot authorizes one simultaneous request for its deal; further concurrent requests consume only independently free, unpromised capacity, else busy. Revalidate on existing offer renewal and actual failures, not indefinite startup readiness.

Canonical model identity is SHA-256 of the exact API model name (§4), one K1 Book per model and pricing method (M G3). Protected-inference X6 requires a separately verified actual upstream security protocol supported by the measured release, not a generic HTTPS/OpenAI-compatible label. Hosting-provider console/attestation admission remains distinct (§22).

## 5. Keys and the key manifest

| Key | Algorithm | When created | Purpose |
|---|---|---|---|
| `sign` | Ed25519 | at the first start, from `OsRng`; a handoff brings it from the old instance (§6.2) | signatures of receipts, certificates and reports; the public part is the miner key |
| `kem` | X25519, KEM `DHKEM(X25519, HKDF-SHA256)` | at the first start, from `OsRng` | decryption of the operator's secrets (§9.4) |
| `tls` | ECDSA P-256 | Generated inside the miner at the first start | HTTPS server identity; `SHA-256(DER SubjectPublicKeyInfo)` is attested in manifest v2 |
| provider working key | defined by the provider | in the plugin's `activate` (§11.2) | calls to the provider |

The secret parts live in process memory and, encrypted, in the sealed state (§6.1). They are not returned by any method and are zeroed when released. A restart restores them from the sealed state; without one it creates new keys.

**Key manifest.** The HTTPS miner emits version 2. Its exact JSON bytes use alphabetical object-key order, no whitespace and lowercase hexadecimal values:

```json
{"kem":"<hex32>","operator":"<hex32>","sign":"<hex32>","tls_spki_sha256":"<hex32>","tools":{"seller":{"tls_spki_sha256":"<hex32>","wallet_ed25519":"<hex32>"}},"v":2}
```

- `operator` — the operator key (§9.2); `null` until it is set.
- `tools` — all seller programs from `--tool`. For each, the destinations registered by it (§10.5); the value is 32 bytes.

`key_manifest_hash = SHA-256(manifest bytes)`. The manifest changes when the operator key is set or a seller program registers a key. Every attestation pins the current manifest bytes.

The top-level `tls_spki_sha256` is exactly 32 bytes, encoded as 64 lowercase hex characters. It hashes the DER SubjectPublicKeyInfo of the miner's own HTTPS key, including its algorithm identifier. It is distinct from a seller program's TLS hash under `tools`. The core derives it from its internally generated key before opening the API; no API, tool, credential or runtime input may supply or replace this hash or the private key. A restart without a sealed state generates new keys (§6.1).

`v` is always 2; version 1 is not used. The deployment module's own identity uses the same manifest with its TLS key (section 22.5). The shared verifier rejects another version, unknown fields and a missing or malformed TLS hash, and verifies the exact canonical bytes.

This change does not alter the version-1 evidence envelope, the REPORT_DATA formula in section 7.1, the `VerifiedTee` output or the AVM SDK adapter's output envelope. After successful verification, the deployment module reads the TLS hash from the same manifest bytes whose SHA-256 equals `VerifiedTee.key_manifest_hash`.

## 6. State and life cycle

All state is kept in process memory; only the keys and the owner's data of §6.1 are also sealed, and the rest is rebuilt after a restart:

| Data | When it changes |
|---|---|
| keys `sign`, `kem` | never; a handoff replaces `sign` once (§6.2); a newer `critical_at` gives new keys, which the seller program sends only after the deals of the old keys have ended (§6.1, `TEE_Market.md` P17); a firmware update or a host remedy applied while the miner runs gives new keys at its next start (§6.1) |
| operator key | once (§9.2), with a handoff (§6.2), or with new keys (§6.1) |
| `last_seq` | with every accepted secret (§9.4) |
| profile session | with every accepted `provider_credential`; the mutable part `state`, tokens and the evidence cache, is updated by the plugin (§11.2) |
| seller program data: name → (bytes, `seq`) | with every accepted `tool_data` |
| seller program keys: destination → 32 bytes | `PUT /v1/tool/keys` (§10.5) |
| receipts, until their seller program deletes them (§10.7); probe receipts retained per (provider, model) under §10.7/10.9, released on successor completion or authenticated removal | after every request to the provider or `429 busy` answer (§10.6) |

**Start:**
1. Parse measured release arguments and initialize the compiled shared adapter. In production start with no endpoint grants until the operator supplies authenticated provider credentials (or restores their valid sealed grants) and actual TLS discovery succeeds (§4/9.4); test profiles are test-only.
2. Open the sealed state (§6.1) and restore its items. While no owner binding is restored, generate inside the process the random owner-binding `bootstrap_nonce`. With a restored slot, construct manifest v2 from the restored public identities; without one, `sign`, `kem`, `tls` and manifest v2 come when the first body of §10.13 arrives, after step 3 (key mark rule of §6.1). All of this happens before opening the public API.
3. Bind the port of the operator API (§3.4) before creating any tool socket, so that no seller program can take that port. For each seller program, remove an old `/run/miner/<id>/miner.sock` and create the socket. In dstack, mode `0666` is acceptable inside a separate volume visible only to that tool (section 3.3). In the UKI, the OS denies access to another tool's socket: init runs every tool under its own uid and gid without supplementary groups and creates `/run/miner/<id>` owned by the miner's uid and that tool's gid with mode `0750`. Only the miner and that tool can reach the socket; another tool's `connect` fails with `EACCES` before any API request. The QEMU guest check `deploy/uki/test_qemu_guest.py` boots the release init and miner with two tools and records both outcomes (section 18).
4. Once `sign`, `kem` and `tls` exist, start the miner's HTTPS API with its certificate of section 8.1 on the listener bound in step 3. Connections that arrive earlier wait unanswered. The local tool sockets retain their existing transport and can be initialized earlier. No plaintext operator API is opened.

Until the owner is bound, the status, the attestation (gated as in §9.3) and the registration of seller program keys are available. `POST /v1/secrets`, `POST /v1/infer` and `GET /v1/purchase-report` require a completed binding (`409 no_operator`). Inference and the usage statement additionally require a profile session (`503 not_ready`).

**Stop on SIGTERM:** stop accepting, abort the unfinished requests to the provider (they are not certified) and exit with code 0. The memory state is lost; the sealed state stays, and the next start restores it and rebuilds the rest (§6.1). Without a sealed state the next start creates new keys and requires a new operator key and new sessions.

### 6.1 Sealed state

Keeps the keys and acknowledged protected state across a restart of the process or of the VM with the same measurement.
Rebuild chain-derived registration, offers and deals from authenticated inputs. Restore acknowledged originals, not unsaved RAM receipts;
resume each deal only within funds reconciled under M P10/P18. Another release without a handoff (§6.2), another machine or a lost disk starts
fresh. A change of the launch parameters also starts fresh. A newer critical policy change gives new keys once the
seller program has ended the deals of the old keys (key mark below). A provider firmware update that raises
`COMMITTED_TCB` or a host remedy, applied while the miner runs, gives new keys at its next start (Start below).

- **What is sealed.** Keys sign, kem, tls, key mark and durable handoff freeze/peer; operator key, full owner binding and last_seq; each accepted user provider credential scoped to its exact authenticated origin; seller program tool_data, registered keys and own state. Receipts, mutable sessions, quotas and live admission are not sealed. At restore independently reinstall current authenticated K3/K4 views and revalidate the restored exact owner grants and live TLS/discovery before activating any restored credential or serving. Re-qualify capacity and reconcile original outstanding offers/deals and native effects before funding new offers (M P3/P8/P19); no credential activation from a stale sealed profile or on another origin. Seal the P12 admissions, exposures, certificates in completion order with times, triggers and original signed wallet calls through final disposition. Keep X6 evidence under its own release rule.
- **Key mark.** `sign_mark`, the `critical_at` (§10.13) that `sign` is known to postdate. At a start without a slot to
  restore, the miner creates `sign`, `kem` and `tls` only when the first body of §10.13 arrives, with `sign_mark` =
  that body's `critical_at`, and seals them, where it seals, before any use. Until then its public API is not open and
  every tool endpoint except `PUT /v1/tool/admitted` answers `503 not_ready`. When a received `critical_at` is greater
  than `sign_mark`, the miner erases both slots and starts fresh the same way, with that body: every critical change
  of a platform makes the keys of every miner of that platform that predate it leaked (§20.2). The seller program
  sends that body only after the deals of the old keys have ended (`TEE_Market.md` P17), so until then the miner
  keeps, serves and attests with the old keys. When a greater
  `critical_at` retires a generation, an API request already dispatched to that generation whose response has not yet
  been handed to the server of its connection returns `503 not_ready`, without any result, certificate, signature,
  manifest or attestation of the retired generation. This rule applies to both APIs and all their handlers, including
  a pending receipt request. Such a request is abandoned before its handler resumes signing, changing instance state
  or starting further provider operations. For a streaming response whose head has already been handed off, the miner
  hands off no further bytes of that generation; bytes still queued in the miner are discarded. Retirement does not
  retract bytes already handed off or an external operation started before retirement. A new request is dispatched to
  the current generation and follows that handler's normal response rules. For generation retirement, a completed API
  response is sent when the connection server has taken ownership of its status, headers and buffered body. Finishing
  the handler or its last guarded poll leaves the response unsent until that transfer. The transfer and retirement are
  ordered under one generation gate, which is released before any write waits on the peer. No socket write or
  acknowledgement by the peer is required for this handoff. Transferring a streaming response's head does not transfer
  bytes still queued by the miner; section 10.6 step 10 applies separately to those bytes. The deployment module has no seller program; it follows its own rule
  (§22).
- **Sealing key on SNP.** The miner obtains a 32-byte key from the AMD secure processor with `SNP_GET_DERIVED_KEY`
  through `/dev/sev-guest` [21, 32]: the 32 bytes of message version 1, which the `sev-guest` driver of the release
  image sends; `ROOT_KEY_SELECT = 0` with `KEY_SEL = 1`, so the first word is 2 and the root is the VCEK, never a
  VLEK; `GUEST_FIELD_SELECT = 0x2f` (guest policy, image ID, family ID, launch measurement and TCB version); VMPL 0;
  guest SVN 0; and `TCB_VERSION` = the `COMMITTED_TCB` of the miner's own report at the seal, kept in clear in the
  slot header with the report's `LAUNCH_MIT_VECTOR` and `PLATFORM_INFO`; to open a slot the miner asks with the `tcb`
  of its header. The key exists only on this chip, for this exact measurement and guest policy, and only on firmware
  whose TCB is in no component below that `TCB_VERSION` [32], so another release or another machine cannot open the
  state. Where the firmware refuses the request (the VCEK disabled or masked, as on a host that offers only a
  VLEK), there is no sealing. These values differ from the request of the 2026-11-05 hardware experiment
  (`bench/snp-sealing`) in `KEY_SEL` and the TCB bit; the
  experiment is repeated with them, in the release UKI, before adoption. The miner seals only while its own report has
  `COMMITTED_TCB` equal to `LAUNCH_TCB`, which the verifier checks against the floor (§20.2): the key request requires
  `TCB_VERSION` not above `LAUNCH_TCB`, and a `TCB_VERSION` below it would let the older committed firmware, to which
  the host can roll back [32], open the state. Otherwise it writes nothing and keeps its keys, new or restored, in
  memory with `"sealed": false` (§9.1) until its next launch. The key is never written, logged or returned.
- **TDX (dstack).** No sealing: the miner starts fresh at every start (§3.2).
- **Storage.** The state disk of §3.5, read and written only as raw bytes; it is never mounted and holds no
  file system. It has two slots: slot 0 starts at byte 0 and slot 1 at byte 2 MiB. A slot is `TMSTATE1` ‖ `u64be seq`
  ‖ `tcb` (the 8 bytes of the `TCB_VERSION` above, as in the report) ‖ `launch_mit` and `platform_info` (the 8 bytes
  each of the report's `LAUNCH_MIT_VECTOR` and `PLATFORM_INFO` at the seal, as in the report) ‖ `u32be length` ‖ a
  random 24-byte nonce ‖ the XChaCha20-Poly1305 ciphertext of the state with its 16-byte tag, these two `length` bytes long,
  with the first 44 bytes as associated data. The miner reads the slot that opens with the higher `seq`. It writes,
  with `seq` one above the higher of the slots that open, a slot that does not open if there is one, else the slot
  with the lower `seq`, and flushes the disk before it answers. In these two rules a slot that Start below does not
  restore counts as one that does not open. The sealed state is at most 1 MiB, and slot 1 ends within the disk; a
  disk that cannot hold slot 1 with an empty state is not used, and the miner keeps its keys in memory with
  `"sealed": false` (§9.1) until its next launch.
- **When.** After every ordinary change of a sealed item, before answer. A write or flush that fails is tried again
  once at once; if it fails again, the disk is a machine error: the change is refused with `500 internal`, the
  miner keeps its accepted items and keys in memory, writes nothing more and returns `"sealed": false` (§9.1) until
  its next launch, as when the disk fails at Start below. For handoff the exclusive §6.2 freeze and ordered erasure rules apply; a frozen state is restored frozen, and no generic change can overwrite or erase that marker before all runnable copies are durably erased.
  Changes that arrive while a write runs go together into the next write, so one write and flush answers many calls. A change that
  would bring the sealed state above 1 MiB, or slot 1 past the end of the disk, is refused with `413 too_large`.
- **Start.** The miner requests a key only while its own report has the current and the committed firmware
  (`CURRENT_MAJOR`, `CURRENT_MINOR`, `COMMITTED_MAJOR` and `COMMITTED_MINOR`) both at 1.58, the revision of [32];
  otherwise it makes no request, restores and seals nothing, and `GET /v1/status` returns `"sealed": false` (§9.1), so
  on a later firmware the miner runs unsealed until a release reads its ABI. There is no trial request, no request of
  message version 2 and no second request after a failed one: after a request that the firmware does not know, or a
  response that the driver refuses, the driver deletes the guest's message key and the miner gets no attestation
  report until the VM restarts. If a slot opens, the miner restores every sealed item; a state that opens is used
  whole or not at all. A slot whose `tcb` is lower in any component than the current `COMMITTED_TCB` or `LAUNCH_TCB`
  of the miner's own report is not restored, and neither is a slot whose `launch_mit` or `platform_info` differs from
  the current report: the miner starts fresh, so a firmware update or a host remedy gives new keys that the old state
  never held. If no slot begins with `TMSTATE1`, it creates new keys by the key mark rule above and seals them. If a
  slot begins with `TMSTATE1` but none opens, or the key request or the disk fails, it creates new keys by that rule,
  keeps them in memory only and writes nothing; `GET /v1/status` then returns `"sealed": false` (§9.1). The owner
  erases the disk through the provider to start sealing again.
- **What the host can do.** It can erase the disk: the miner then starts fresh, as without sealing. It can give back
  an older slot: the miner then restores an older, authentic sealed state of its own, with the older `config`,
  credentials and unsent certificates. Money is decided on chain, so an older state or a copy cannot make a deal pay
  twice (`TEE_Market.md` S2); it can republish older prices, lose certificates not yet sent and admit again a request
  number awaiting settlement, at the seller's provider cost. The operator client compares `last_seq` of `GET /v1/status`
  with the last `seq` it sent and sends its secrets again when it is lower (§14). A copy of the disk can also revive
  an instance that handed its state over (§6.2). The `platform_info` of the slot header stops only an honest host,
  since no bit of `PLATFORM_INFO` is in the sealing key: a launch of the same image and guest policy at the same TCB
  with the same mitigations but another `PLATFORM_INFO`, for example with `ALIAS_CHECK_COMPLETE` (bit 5) clear,
  derives the same sealing key, so a host that reads the miner's memory in such a launch can open the state and seal
  one of its own.

### 6.2 Handing the state to a new release

Moves only the existing signing authority and its admitted tools' state to an admitted sealing miner of the same platform. The source A and destination B must never serve concurrently under the transferred authority. The operator provisions B's own provider credentials and tool inputs afresh; B retains its local KEM and TLS keys and starts its secret sequence at zero.

1. Owner attests B (§14) and sends A existing handoff secret (target B <host>:<port>, plaintext {"sign":"<hex32>","measurements":"<base64>","collateral":"<base64>"}). Freeze A's admission (a new request of the seller program gets `503 not_ready`) and drain actual outstanding requests and seller/evidence obligations (not undeletable completed probe receipts).
2. A pins B's attested server TLS SPKI on every connection and sends existing /v1/import/start {nonce,sign,measurements,collateral}, passing B's public appraisal opening (the exact base64 bytes supplied by the owner in step 1). B verifies its own fresh report against those bytes and authenticated K3 measurement digest under its current §10.13 view; receiving those bytes supplies no authority. The import/start body is limited to 2 MiB like import/finish. B answers fresh nonce-bound evidence and its one-use nonce, valid until it is used, B restarts, or B begins another import (§17); done only for the exact imported authority. Otherwise B must be unbound and sealing (409 operator_set/unsupported).
3. Each verifies actual own and peer admission, expected sign, platform and policy under §10.13. A checks B's server SPKI on each actual HTTPS connection; B verifies A's fresh nonce-bound evidence, not a nonexistent client TLS server certificate. B checks public key derived from imported secret equals A's attested sign. For done A reads complete signed original owner binding through status on a connection pinned to the same B and compares it exactly, not only the manifest operator.
4. Before finish could reach B, A durably stores frozen state bound to B's verified server TLS SPKI. Original B sign is checked before import; after import it is replaced and need not be stored. Send existing /v1/import/finish with nonce-bound evidence, collateral, measurements and HPKE to B's attested kem; info tee-miner/v1/handoff, aad A nonce ‖ B nonce, max 2 MiB. Plaintext only sign, sign_mark, original owner binding and admitted tools' own state. Recheck §10.13 at actual transfer/commit. B verifies exact nonce, unbound sealing state and applicable policy; reject sign_mark below effective transfer mark or above B's destruction mark. B seals authority/binding with fresh local keys and seq zero, then answers success.
5. On verified success or exact same-peer done, erase and flush every older runnable slot first, keeping the latest durable frozen slot intact; erase and flush that frozen slot last and exit without any subsequent state/seq write. Ordinary restart restores freeze until the same peer outcome is resolved; lost acknowledgement, timeout, malformed response or a later stale nonce never unfreezes A. Only definitive pre-write refusal resolving the original attempt or proof finish was never delivered permits resumption. B registers again, user supplies its own fresh credentials and config, and seller updates open-deal endpoints (P2/P16/S9). Host restoration of an authentic older snapshot remains the explicit §6.1 limitation.

Each endpoint requires the current authenticated P13/K3/K4 view under §10.13, own and peer unretired release, actual compiled policy compatible with selected policy and sign_mark >= transfer_critical_at. A known applicable cutoff now reached, failed P13 synchronization, missing current successful P13 decision, or unresolved selection forbids export/import even during P17 drain. A transfer phase uses a current authenticated decision refreshed after the phase is requested and before the actual export or commit; the measured seller supplies it through existing §10.13 at the next successful P13 observation. When there is no known cutoff no finite cutoff is invented. For A the measured seller supplies its local public opening via existing §10.13: exact K3-admitted measurements bytes, and original typed vendor collateral obtained by the operator under M P2. For B use the target opening in import/start, which works before owner binding. Each core independently verifies its fresh own report against that local opening and actual admitted K3 digest, platform, effective policy and cutoff, and repeats required checks at export/commit; A reuses its local pair in import/finish. Peer-supplied public bytes are only openings, never self-identity authority. If either local opening cannot be established, refuse; A without its own answers `403 peer_rejected`. Only destruction may wait for drain; no independent clock/proof.

No other path brings keys into a miner. A miner exports its state only to a verified instance of a release that GOSH
published in the contract with the deployer and miner code, as its seller program reads it through its node (§13):
that contract is the authority over releases, so a false view of it is the one way to move the keys to another
image.

## 7. Attestation

### 7.1 REPORT_DATA

```
report_data = SHA-512( "tee-miner/v1/attest" ‖ 0x00 ‖ nonce ‖ key_manifest_hash )   — 64 bytes
```

Here `nonce` is a one-time number: 32 bytes from the verifier. The attestation source is selected at start and does not change: dstack if only `/var/run/dstack.sock` exists, an SNP report if only `/dev/sev-guest` exists; both or neither is a startup error. Inside the miner this is one interface with two implementations.

- **dstack.** The miner calls `DstackClientV1::new(Some("/var/run/dstack.sock")).attest(report_data, false)`. The explicit path excludes overriding the address by the variable `DSTACK_SIMULATOR_ENDPOINT`, which the SDK would otherwise read [6]. dstack returns a `VersionedAttestation` in MessagePack: the platform quote, the event log and `report_data` [1].
- **`/dev/sev-guest`.** The miner requests `SNP_GET_EXT_REPORT` of Linux `uapi/linux/sev-guest.h` with this `report_data` and VMPL 0, first without a certificate buffer and, when the host refuses that with `SNP_GUEST_VMM_ERR_INVALID_LEN` and names the length of its certificate table, once more with a buffer of that length; it does not use `sev::firmware::guest::Firmware::get_ext_report`, whose table parser follows the host's offsets without a bound. It itself assembles a `VersionedAttestation` of the same format: `platform.kind = "sev-snp"` with the report and `cert_chain`, `stack.kind = "uki"` with `report_data`, without an event log and without the dstack configuration. Of a report signed with a VLEK (`SIGNING_KEY = 1`, §20.3), `cert_chain` holds, as its one entry, the VLEK certificate that the host's certificate table of the GHCB specification gives under the VLEK GUID: the table's 24-byte entries hold a GUID, an offset from the table's start and a length, both 32-bit little-endian, up to an entry with a zero GUID. `cert_chain` is empty of any other report, whatever the host returns, and of a VLEK report when the host returns no table or one without a VLEK that fits its buffer, so the container of a VCEK report is unchanged. The miner checks no certificate: the host's certificates are untrusted, and the verification supporting data (collateral) is supplied by the sender (overview §5); of a VLEK report, the seller's client takes that entry as its VLEK (`TEE_Market.md` P2).

### 7.2 Evidence

The hardware attestation report (hereinafter, the report) is a TDX or SNP report. Its authenticity is established by verifying the signature with the attestation key and the certificate chain up to the trusted root of the processor manufacturer (§20.1). The attestation data set (evidence) includes the verifier's nonce, the key manifest and a `VersionedAttestation` with this report; for dstack it also contains the event log, and for `/dev/sev-guest` of a VLEK report the host's VLEK certificate (§7.1). The evidence is passed in this form:

```json
{"v":1,"nonce":"<hex32>","key_manifest":"<base64 of the manifest bytes>","attestation":"<hex VersionedAttestation>"}
```

`attestation` in hex: for dstack, as returned by the guest agent, and `dstack-verifier` accepts it as is [5]; for a provider CVM, the container of §7.1 with `stack.kind = "uki"`, which only our verifier understands. The manifest and `report_data` are taken from one state snapshot.

### 7.3 Evidence verification

1. **Platform.** On chain, the WASM verifier of overview section 5: in the Acki Nacki runtime each deployment selects one contract type, SNP (`sev-snp` for dstack and the measured UKI), TDX (`tdx`) or Nitro (`nitro`, only for the deployment module's enclave, section 22); evidence of another platform gives `unsupported_evidence`. The Rust core is shared. Off chain, for dstack `dstack-verifier`, `POST /verify {"attestation": …}`, and for a provider CVM a native build of the same verifier. In dstack, `is_valid = true` and `os_image_hash_verified = true` are required, and on TDX also `acpi_tables_verified = true`. `tcb_status` is checked by the policy of overview §5 [5].
2. **Release.** dstack: `app_info.compose_hash` equals the `release_id` of an approved release, and `app_info.os_image_hash` is in its list (`release_rejected` otherwise). Provider CVM: the report's `MEASUREMENT` equals one of the expected measurements of an approved release; each one is recorded together with what it was computed from: the SHA-256 of the published provider firmware, the UKI `release_id`, the number and type of vCPUs, and the guest features; `HOST_DATA` and `ID_KEY_DIGEST` are zero (`policy_rejected` otherwise). The verifier returns the `release_id` of the matched measurement.
3. **Binding.** `details.report_data` equals the value of §7.1 computed from its own `nonce` and the `SHA-256` of the base64-decoded `key_manifest`.
4. **Freshness.** The `nonce` was issued by the verifier itself and has not been used yet.
5. **Keys.** Read `sign`, `kem`, `operator` and `tools.*` from the verified canonical manifest. For manifest v2, also authenticate its mandatory top-level `tls_spki_sha256` under the strict schema in section 5. The generic verifier does not perform a network handshake; the deployment caller performs the connection-key comparison required by section 22.1.

An attestation with such a `report_data` is obtained only by the process with `dstack.sock`, that is, the miner (§3.3). The guest agent's external port does not accept `report_data`. Its frozen method `GetAttestationForAppKey` attests the dstack application key in the dstack format, and the v1 `Worker` does not issue key material [1, 2]. On a provider CVM, `report_data` is set only by the process with access to `/dev/sev-guest`, the miner (§3.5).

## 8. General API rules

### 8.1 Transport and encoding

**Addresses are never public.** The address of a miner or Sandbox server (IP, port or URL) is never published in clear text: every message, event, record and certificate that carries it carries it only encrypted to the key of the party that must connect. The addresses of the miner that a BYOP Sandbox must refuse go to that Sandbox alone, over the TLS connection of the miner; the Assignment that the customer reads has only their hash with a secret salt, so that nobody finds them by trying (`GOSH_Sandbox_Interfaces.md` §§2, 4.2).

- The target miner's operator API uses HTTP/1.1 over TLS 1.3 on the port of the launch data, or on 8700 without launch data. TLS terminates inside the miner process. Plain HTTP on that port, HTTP fallback, certificate-verification bypasses and a TLS-terminating external proxy are forbidden. Seller-program Unix sockets retain HTTP/1.1 without TLS and their existing OS isolation rules.
- Operator secrets remain HPKE-encrypted to `kem` and signed by the operator. TLS does not replace owner binding, request signatures, hardware verification or source-of-authority checks. An unauthenticated status body is not proof of the miner identity. Firewall restrictions remain an availability measure, not a substitute for authentication.
- Request bodies are JSON (`Content-Type: application/json`). An unknown field in a request gives `400`.
- 32-byte values, hashes and signatures are encoded as lowercase hex without `0x`. Other bytes are base64 (RFC 4648 §4, with padding), unless the form of their field below says hex. Integers are JSON numbers up to 2^53 − 1 except fields explicitly specified as exact native integer lexemes (including §10.10 and all §10.13 native u64 fields, including deadlines). Time is Unix milliseconds by the guest's clock; the clock is controlled by the host, so the time is informational only.

**Public address.** Public-address selection prefers IPv4 over IPv6 and the numerically lowest address within that family. A Sandbox server applies the rule to its configured interfaces, the console plugin to the API's `ip_addresses`. The first VPSBG UKI profile uses the public IPv4 address from its existing `cidata` `network-config`. This profile does not add IPv6 network configuration at boot or support an IPv6-only UKI deployment. HTTPS address handling and miner listeners still support IPv6 in runtimes where IPv6 is already configured.

The miner and console use the same address classifier. Eligible addresses are ordinary IPv4 unicast addresses or IPv6 global-unicast addresses in `2000::/3`, together with special-purpose addresses explicitly marked globally reachable. Apply the most-specific entry in the IANA [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/) special-purpose registries, using their 2025-10-09 snapshot. Entries marked non-global, indeterminate, deprecated or reserved are ineligible; multicast and broadcast are also ineligible. The release contains this fixed classification and does not fetch a registry at runtime. Address classification supplies a candidate, not proof of reachability, address assignment or physical placement.

The deployment module independently obtains its expected address from the authenticated console response; it never trusts the miner's IP assertion.

**Certificate.** The miner generates its TLS key internally and presents a self-signed certificate for it. No certificate authority is used, because its public logs would publish the address. A client checks the connection by the attested key: the SHA-256 of the DER SubjectPublicKeyInfo of the leaf certificate equals `tls_spki_sha256` of the freshly attested key manifest. The names and dates in the certificate carry no authority; it is valid far longer than a machine runs and is never renewed. The key is persisted only encrypted in the sealed state (§6.1).

**Test builds.** A test build differs from a release build only in what tests need, such as test inputs, test keys and diagnostics. It presents the same self-signed certificate, and its clients make the same checks. Release builds of the miner and of the deployment module contain no test input and no test key, and a test build's `release_id` is never admitted as a release.

The operator API's port serves the HTTPS API. The provider's ingress configuration must allow the authorized clients to reach it. After a greater `critical_at` retires a generation (§6.1), its certificate and TLS key serve no new TLS session: a handshake that selects a certificate after the retirement, or that begins its signature after it, fails. A session established before the retirement is not torn down; each request on it is dispatched to the current generation.

Use the repository's TLS, X.509 and signing libraries; do not implement cryptographic primitives or a new general configuration framework.

The HTTPS code and manifest v2 require a new measured miner release and its normal admission checks. The release publishes its canonical image hash and expected hardware measurements; runtime IPs, generated keys and certificates do not change those image bytes. A release or provider integration is not qualified for section 22 merely because its previous plaintext API or stock-OS cloud-init worked.

### 8.2 Errors

An error body is `{"error":{"code":"…","message":"…","metadata":{…}}}`; every error of the miner and of the deployment module has this one form (owner's decision of 2026-11-08). `code` is the machine-readable reason. `message` is a short English description of what failed, readable by a person. `metadata` carries the additional data of that error, such as the failure certificate (`certificate`, section 12.3), the provider's details (`provider_code`, `raw`) or a deployment's step and console IDs (section 22.6), and is omitted when there is none. `message` and `metadata` contain no secrets and no request bodies.

The codes, their HTTP statuses and meanings are the list of `TEE_Market.md` §3.2; the miner and the deployment
module return no other code.

### 8.3 Summary of methods

| Method | Operator API | Seller program, unix socket |
|---|---|---|
| `GET /v1/status` | §9.1 | §10.1 |
| `PUT /v1/operator` | §9.2 | — |
| `POST /v1/attest` | §9.3 | §10.2 |
| `POST /v1/secrets` | §9.4 | — |
| `GET /v1/purchase-report` | §9.5 | §10.3 |
| `GET /v1/tool/data/{name}` | — | §10.4 |
| `PUT /v1/tool/keys/{purpose}` | — | §10.5 |
| `POST /v1/infer` | — | §10.6 |
| `DELETE /v1/infer` | `context` | §10.6, step 11 |
| `GET /v1/receipts/{request_id}` | — | §10.7 |
| `GET /v1/receipts/by-context/{context}` | — | §10.7 |
| `DELETE /v1/receipts/{request_id}` | — | §10.7 |
| `POST /v1/invoice` | — | §10.8 |
| `POST /v1/offer` | — | §10.10 |
| `POST /v1/handover` | — | §10.11 |
| `PUT`, `GET /v1/tool/state` | — | §10.12 |
| `PUT /v1/tool/admitted` | — | §10.13 |
| `POST /v1/import/start`, `POST /v1/import/finish` | §6.2, from the old instance | — |
| request certificate | — | in the receipt, §10.8 |

## 9. Operator API

### 9.1 `GET /v1/status`

No parameters. Response 200:

```json
{
  "v": 1,
  "version": "1.0.0",
  "started_at": 1761700000000,
  "key_manifest": {"kem": "<hex32>", "operator": null, "sign": "<hex32>", "tls_spki_sha256": "<hex32>", "tools": {"seller": {}}, "v": 2},
  "key_manifest_hash": "…",
  "last_seq": 0,
  "sealed": true,
  "bootstrap_nonce": "<hex32>",
  "owner_binding": null,
  "slots": {"max": 0, "busy": 0, "free": 0, "connections": 0},
  "profiles": {
    "https://api.example.com/v1": {"plugin": "openai-chat-completions", "models": ["example-model"], "context_lengths": {"example-model": null}, "region": null, "data_policy": null, "ready": false, "key_origin": null, "key_id": null,
                    "slots": {"max": 0, "busy": 0, "free": 0}, "probe": null}
  },
  "tool_data": {"seller": {}},
  "sale_capacity": null
}
```

- `key_manifest` — the same manifest (§5) as an object.
- `profiles.*.ready` — whether there is a session; `key_origin` (`miner` or `operator`) and `key_id` are taken from the session (§11.2); `region` and `data_policy` are from the profile (§4). Profile map keys are exact canonical endpoint URLs. `models` lists actual discovered model IDs; `context_lengths` maps each listed model to a positive u32 from actual authenticated provider metadata or the probe (§10.9), or null if unknown. `requests` counts the running requests of each model by state (§10.6, step 8). Unknown data_policy/region is null, never a protected or no-retention claim.
- slots: actual global/profile concurrent request limit, busy/free (existing fields). Global slots.connections:u32 is the measured simultaneous buyer-socket allowance within the single qualified whole-CVM connection/FD budget (§10.6), or lower; zero without qualification. Count every accepted buyer socket from accept before handshake through actual close, alongside all provider, operator, chain, ACME and background sockets. An idle buyer socket consumes physical resources, not a provider stream. Close above allowance unread; an idle one is kept under M P9; no new owner setting, service or ledger. Add the measured seller's non-secret per-pair allocation summary to the existing status response, not a new endpoint: requested = config.models[model][provider].deals; reserved = distinct standing/unresolved/pending/live P8 reservations; offered = currently proved orderable funded slots; active = actual running requests. Counts u32; no credentials, private seller endpoint or wallet seeds; public provider endpoint keys are canonical URLs. Report actual qualified local and provider limits via existing slots.max and profiles[endpoint].slots.max, and qualification/probe status via existing profiles.*.probe. If seller view is unavailable/stale, report allocation as unavailable (null) rather than invent counts. Distinguish zero available capacity from unknown. The status field sale_capacity is null when unavailable, otherwise {config_seq:u64,models:{canonical_model:{endpoint:{requested:u32,reserved:u32,offered:u32,active:u32}}}} (the same model/provider map as P2; include removed pairs with unresolved reservations using requested=0). The seller supplies this derived non-secret snapshot on its existing exclusive §10.13 socket as {sale_capacity:<object or null>} whenever its applied config or counts change, and null on invalidation. Core exposes the last actual supplied observation, not an authority grant or a separately persisted ledger. config_seq is the actual accepted P2 tool_data sequence, not merely the last provisioned envelope. No additional public endpoint.
- `tool_data` — for each seller program: the data name → the `seq` with which it was accepted.
- `bootstrap_nonce`, `owner_binding` — §9.2.
- `sealed` — whether the miner keeps its state sealed (§6.1); `false` on TDX and after a start that found a slot it could not open.
- `profiles.*.probe` — the latest channel probe group by model (§10.9): `{"<model>": {"request_id": "…", "ok": true, "paid": true, "first_token_ms": 412, "tokens_per_s": 87.3, "at": 1761700000000}}`; `null` until a group starts. Use the first admitted member's request_id as the group's representative and its actual timing metrics for these existing fields; they are not a capacity proof. `ok=false` while pending or failed, `ok=true` only on the complete group success under §10.9; `paid=true` once the provider sent a token or a token count to a member of the ended group. For each configured model not currently for sale, `sale_blocked` maps its exact model ID to the current non-secret reason (M P8).

The response is not attested. The operator trusts the `sign` and `kem` keys only after verifying the evidence (§7.3).

### 9.2 `PUT /v1/operator`

A signed, one-time owner binding.

At a start without a restored owner binding (§6), create one random 32-byte `bootstrap_nonce` C. Status exposes C and
`owner_binding: null` until initialization succeeds. C is distinct from the
independently fresh nonce R supplied to the attestation endpoint (§9.3).
Verifiers still issue, associate and consume R under their own trusted policy.

`PUT /v1/operator` accepts exactly:

```json
{
  "v": 1,
  "network": "<hex32>",
  "owner_contract": {"dapp_id": "<hex32>", "account_id": "<hex32>"},
  "owner_pubkey": "<hex32>",
  "miner_pubkey": "<hex32>",
  "nonce": "<hex32 bootstrap nonce C>",
  "owner_sig": "<hex64>"
}
```

Hex is lowercase, exact length and without a prefix. Unknown fields are
rejected. Version is 1; network and both address components are nonzero.
`network` is an opaque identifier chosen from the caller's trusted policy.
The address contains dapp and account identifiers in that order. The owner
binding key is Ed25519; this does not prescribe every AVM contract's ownership
or delegation policy.

Both parties sign the same 32-byte SHA-256 digest of the following 220 bytes:

```text
ASCII("tee-miner/v1/owner-binding") || NUL || u8(1)
|| network[32] || dapp_id[32] || account_id[32]
|| owner_pubkey[32] || miner_pubkey[32] || bootstrap_nonce_C[32]
```

The miner checks its actual signing key and C, strictly verifies the owner's
signature, and atomically stores the owner and binding before issuing its own
signature. There is no arbitrary signing endpoint. Malformed input or a wrong
instance/C is `400 malformed`; an invalid signature is `401 bad_signature`.
A different valid binding after initialization is `409 operator_set`.
An identical valid retry returns `200` with the stored proof without changing state.

The successful response, `200`, contains the current `key_manifest_hash` and
`owner_binding`: the request's identity fields, `binding_hash`, `owner_sig`
and `miner_sig`. Status also returns this complete stored proof. The manifest's
operator is the accepted owner key. C remains readable after consumption;
the stored binding makes the initialized state explicit.

Before binding, status, attestation (gated as in §9.3) and necessary local tool-key declaration
remain available. Credentials, inference and purchase reports require a completed binding
before any provider side effect.
Subsequent administrative mutations use the owner signature, HPKE and
monotonic secret sequence of §9.4. There is no owner-reset endpoint within an instance.

The owner verifies fresh platform evidence and the selected instance keys
before signing initialization or sending credentials, then verifies both
binding signatures and the final manifest. This works without SSH, cloud-init,
a provider firewall or an individual image. It cannot prevent another valid
key holder from winning first initialization of a publicly reachable instance.
Such foreign initialization is detectable; no cloud-account ownership claim
is implied.

The accepting contract or trusted caller establishes the authorized owner key
and intended network/address from authenticated state. It verifies the binding
against the attested signing key and exact expected tuple. A submitted address,
double signature or boolean does not independently establish AVM authority.
The caller owns registration and challenge consumption.

`miner_pubkey` is the `sign` key of this instance. The miner verifies the owner's signature with `verify_strict` and writes `key_manifest.operator = owner_pubkey`. The miner key signs only objects whose bytes the miner builds itself (§12.1).

If somebody else manages to make the binding first, the owner will see a foreign key in the verified manifest (§14, step 3), erase the disk through the provider and restart the CVM, because a restart alone restores the sealed binding (§6.1). This is a denial of service, not a substitution: the owner sends nothing without their own signature.

### 9.3 `POST /v1/attest`

Body: `{"nonce":"<hex32>"}`. Response 200 is the evidence (§7.2). Calls to the attestation source run one at a time, and a request waits for its turn; if the source fails, the response is `503 attestation_unavailable`. On the seller program API the method is the same. On both APIs the miner answers only while it holds a body of §10.13 and has applied the key mark of §6.1 to it, else `503 not_ready`, so a key that a critical change made leaked is attested only until the deals of that key have ended (`TEE_Market.md` P17). The operator's step 3 (§14), the deployment module's readiness wait (§22.1) and the seller program's registration and renewal (`TEE_Market.md` P4, P5) wait for it; the seller program sends that body before the owner binding (`TEE_Market.md` P17). The deployment module's own attestation follows its event view instead (§22, `TEE_Market.md` D1).

Calls to the same attestation source run one at a time across key generations; on `/dev/sev-guest` one call is both requests of §7.1. Cancellation of a request does not permit another source call while its already-started report operation remains outstanding. A request cancelled while waiting to call the source starts no report operation. An attestation request abandoned by retirement follows the `503 not_ready` rule of section 6.1, including when its report would otherwise fail.

### 9.4 `POST /v1/secrets`

Body:

```json
{"kind":"provider_credential","target":"https://api.example.com/v1","seq":1,"enc":"<hex32>","ct":"<base64>","sig":"<hex64>"}
```

| Field | Rule |
|---|---|
| `kind` | `provider_credential`, `tool_data` or `handoff` (§6.2) |
| `target` | for `provider_credential`, the canonical HTTPS base URL (§4); for `tool_data`, `<tool>/<name>`, where `<name>` = `[a-z0-9_]{1,32}`; for `handoff`, the new instance's `<host>:<port>` |
| `seq` | an integer greater than `last_seq`; the counter is shared by all kinds and starts at 0 |
| `enc` | the encapsulated HPKE key, 32 bytes |
| `ct` | the HPKE ciphertext |
| `sig` | an Ed25519 signature with the operator key, 64 bytes |

**Encryption on the operator side** — HPKE in base mode [12]:
- KEM `DHKEM(X25519, HKDF-SHA256)` (0x0020), KDF `HKDF-SHA256` (0x0001), AEAD `ChaCha20-Poly1305` (0x0003);
- the recipient key is `kem` from the verified manifest;
- `info` is the ASCII `tee-miner/v1/secret`, `aad` is empty, single-shot seal.

**Signature:**

```
digest = SHA-256( "tee-miner/v1/secret" ‖ 0x00
                ‖ sign                        32 bytes, the miner key from the manifest
                ‖ u8(len kind)   ‖ kind
                ‖ u8(len target) ‖ target
                ‖ u64be(seq)
                ‖ enc ‖ ct )
sig = Ed25519(operator secret, digest)
```

`sign` in the signature binds the message to this instance, and `seq` cuts off a replay within it.

For `kind = tool_data` with target `seller/config`, use the same complete deterministic P2 config validator in core and seller (one shared implementation),
including exact JSON fields/types, address, price/width, collateral schema, canonical provider URLs, model widths and optional offered context bound (M P2). Validate before replacing or sealing accepted bytes. No N2 membership or seller approval of another provider.
Malformed replacement is refused with `400 malformed`; prior accepted config, address and sequence remain unchanged. A valid replacement is atomically accepted and persisted under §6.1 when sealing applies; if persistence fails (§6.1, When) retain the previous accepted config. The seller applies the accepted bytes. A valid configured pair without actual live credential/discovery/qualification stays unsold, not a reason to reject the whole config. Local grant removal or invalidation stops affected work, not the accepted config itself. Confirm actual applied config_seq, not a read cursor. Owner URL authorizes only its credential scope, never an unchecked TLS route, capacity or TEE claim.

**Processing order:**
1. Check that the operator key is set, otherwise `409 no_operator`.
2. Check fields and target: provider_credential target is a canonical endpoint under §4, seller program listed in --tool, or handoff target <host>:<port>; otherwise 400 or 404.
3. Check `seq > last_seq`, otherwise `409 stale_seq`.
4. Verify the signature with the ed25519-dalek function `verify_strict`, otherwise `401 bad_signature`.
5. Decrypt with HPKE, otherwise `400 bad_secret`.
6. Process by kind (below).
7. For ordinary secrets only, on success write last_seq=seq; on error leave accepted state unchanged. Handoff exclusively follows §6.2 freeze/commit/erase rules; never perform a generic post-handler write or revert a durable freeze on uncertainty.

**provider_credential.** For the standard adapter accept only the user's own working API key and exact canonical base_url under §11.6; the signed target and encrypted base_url must be identical. This authenticated grant authorizes the endpoint, not an N2 descriptor. Before any credential-bearing write check URL, actual public DNS resolution and verify TLS for that exact host. Activate, discover models and replace only that exact endpoint's session without exposing its key. A null api_key in the same authenticated body revokes the grant. Seal accepted scope/seq when applicable; restore only after revalidating its exact URL and actual TLS/discovery. First probe and all recovery/higher groups require selected applied config and live P8 claim (§10.9); activation alone does not probe every discovered model. Response 200 {"seq":1,"key_origin":"operator","key_id":null} on activation (actual provider identifier if supplied); on revocation 200 {"seq":1}. Invalid input 400 bad_secret; provider refusal 502/504. Serialize grant replacement/revocation and actual credential/private writes; invalidate old unsent work on observed change, never forward old key or deal to another URL. Already executed work retains settlement rights.

**`tool_data`.** Ordinary bytes are stored for the seller program under name <name> and replace the previous value. The miner checks seller/config as above. The existing seller/policy target carries only bounded public verifier WASM openings under §15; only after owner binding (`409 no_operator`) and after the measured seller registered both its keys (§10.5; `503 not_ready`); it is not sealed, and confers no authority before independent code-hash verification. This is an optional resend, not a prerequisite for bootstrap. Response 200: `{"seq":2}`.

**`handoff`.** The miner hands its state to the instance at `target` by §6.2 and answers after its step 5, or with that section's error. A miner that does not seal (§6.1) and the deployment module answer `409 unsupported`.

### 9.5 `GET /v1/purchase-report?profile=<id>`

Response 200 is an envelope (§12.1) with the usage statement (§12.4). Every call queries the provider anew through the plugin's `spend`; calls for one profile run one at a time.

Errors: no session, `503 not_ready`; the plugin gives no spend, `409 unsupported`; the provider refused, `502` or `504`. On the seller program API the method is the same.

## 10. Seller program API

The seller program connects to the socket `/run/miner/miner.sock` in its container. The seller program is identified by the socket through which the request came; there is no separate authentication. Therefore the OS must exclude the access of one program to the socket of another (§3.3, rule 2; §6, step 3). Any HTTP/1.1 client with unix socket support will do.

### 10.1 `GET /v1/status`

Same as §9.1; it also triggers recovery of each model whose latest group did not pass (§10.9), without duplicating an active group or authorizing unclaimed additional probes.

### 10.2 `POST /v1/attest`

Same as §9.3. It is needed by a seller program that shows the buyer a fresh attestation.

### 10.3 `GET /v1/purchase-report?profile=<id>`

Same as §9.5. This is a spend report for the owner; it takes no part in the payment of requests or in mining.

### 10.4 `GET /v1/tool/data/{name}`

Response 200 is the bytes that the operator passed to this seller program under the name `name` (`Content-Type: application/octet-stream`), and the header `Miner-Seq: <seq>`. If there is no data, `404`. The seller program learns about an update from the growth of `Miner-Seq`: a request with the header `Miner-Seq: <seq>` waits until the data under `name` has a greater `Miner-Seq` and then answers as above, as a receipt request waits for the end of its request (§10.7); a request without that header answers at once. If a read or local application fails, keep the last actually applied sequence, do not report the read cursor as applied, and retry the accepted data at the next read of its event view (`TEE_Market.md` P10). Other seller programs do not see this data.

### 10.5 `PUT /v1/tool/keys/{purpose}`

The destination `purpose` is `[a-z0-9_]{1,32}`. Body: `{"value":"<hex32>"}`. The miner writes `tools.<tool>.<purpose> = value` into the manifest, replacing the previous value, and answers 200 `{"key_manifest_hash":"…"}`. A destination cannot be deleted; only a start without the sealed state clears it (§6.1).

The miner does not check the value. It gets into the attested manifest as a statement of the measured code of the seller program. For the market seller program these are `wallet_ed25519`, the public key of the seller's wallet key, and `tls_spki_sha256`, the SHA-256 of the DER SubjectPublicKeyInfo of the seller program's TLS key.

### 10.6 `POST /v1/infer`

A request to the provider through a profile.

**Query parameters:**

| Parameter | Required | Meaning |
|---|---|---|
| `profile` | yes | the exact canonical endpoint URL, encoded as a query value |
| `model` | yes | the canonical model of the profile |
| `context` | yes | 32 bytes, hex |
| `stream` | no | `true` for a streaming response; `false` by default |
| `cache_long_s` | no | the long cache time in the text of the request's deal, u32 seconds (M G3; §11.2, rule 7) |
| `operation` | no | the path of an operation beside chat (§11.3) |

**Headers:** `Tee-Rates`, the hex of the deal's `rates`, and `Tee-Offer-Text`, the base64 of its text (M G3). The miner counts the request by them; the text must have the SHA-256 of the rates. A chat request without them is counted by the five usual kinds of tokens.

**Body:** a JSON object in the native format of the profile's plugin; for an operation also the body of its `Content-Type`. The model and stream fields in the body have no effect: the plugin substitutes `provider_model` and `stream` from the query.

**Processing:**
1. Check the request:
   - the profile exists, otherwise `404`;
   - the profile has a session, otherwise `503 not_ready`;
   - the model is in the profile, otherwise `422 model_not_enabled`;
   - `context` is 64 hex characters, otherwise `400`;
   - the body is a JSON object, otherwise `400`; for an operation the deal's text has it and the list has a price for the request, otherwise `400`.
2. After request validation make one admission decision against actual common CVM execution/slot, upstream/shared quota, terminal-retention and bookkeeping budgets (§10.6, §17, §18.8). If execution resources are available, reserve one entry, the complete 64 KiB ordinary terminal envelope maximum (§12.2) and required bookkeeping before claiming execution, consuming n or allocating an ID. If terminal space does not fit, return receipt-free 503 not_ready. If execution resources are unavailable, reserve one entry and the exact complete status-3 busy envelope size plus bookkeeping if they fit; otherwise receipt-free 503. With space reserved return immediate 429 busy with {"error":{"code":"busy","message":"…","metadata":{"certificate":{…}}}} (§8.2), the new Miner-Request-Id and the original retrievable status-3 receipt before answering. No slot or provider call on that busy branch. Count actual work/probes/tools against the common physical and upstream limits, at most 256 requests/vCPU and only genuinely unpromised resources for additional qualification. If a probe cannot be admitted defer; only admitted members produce status-2 receipts. Do not evict unresolved originals.


3. Apply the profile's `request_overrides` to the body by RFC 7396 only when defined by a test profile or a genuinely distinct measured adapter (§4). The ordinary shared adapter has no profile overrides.
4. Create a `request_id` of 16 random bytes. Compute `request_sha256` over the original bytes of the seller program's body, and pin the operation identity of §11.2 before any action of the provider.
5. Call the plugin's `prepare` (§11.2). It returns the request to the provider, a decoder and a response parser. A plugin refusal gives `422 rejected_by_plugin`, a provider refusal during preparation gives `502` or `504`; for a refusal of the seller's credentials (the plugin's `BadCredential` or a provider `401`) the HTTP answer is unchanged, and the certificate's `code` is `401` (§12.3); the body is `{"error":{"code":"…","message":"…","metadata":{"certificate":{…}}}}` with a certificate of `status = 4`, as with `429`.
6. Send `Prepared::request` with the core client (§11.4). If the error happened before the response headers, return `502 provider_error`, or `504 provider_timeout` when the operating system gave up a connection whose peer no longer acknowledges, with the header `Miner-Request-Id` and the same body with a certificate of `status = 4`; the receipt gets `http_status: null`. When the provider refuses the request with `400` or `422` and the plugin knows another spelling of it (§11.3), the core sends that spelling as the same request, the known spellings one after another until one is accepted or their list ends, never after another status and never for a protected request. If no spelling is accepted, the response is the latest refusal that names a cause the spellings had not removed, otherwise the first one. It reads a refusal for this only within the memory that the request holds ("Actual CVM capacity" above); a longer one goes on unchanged. The first poll that can submit the prepared provider request is ordered with generation retirement: if the generation retires first, the miner starts no submission. A stop already observable when the competing futures are polled takes precedence over sending. An external operation already submitted before retirement may finish externally; its old-generation result remains subject to the retirement delivery rules.
7. Answer the seller program with:
   - the provider's status;
   - its `Content-Type`, after the plugin's decoder, if there is one (§11.2);
   - the header `Miner-Request-Id`;
   - the body, the provider's bytes as a stream as they arrive, after transfer-encoding is removed and after the plugin's decoder, if there is one (§11.2).

   A response with a `Content-Encoding` other than `identity`, or with a `Transfer-Encoding` other than `chunked`, is not answered this way, because a decoder cannot find a secret in encoded bytes (§11.2, rule 2): it is a provider error, `502 provider_error` with the header `Miner-Request-Id` and a certificate of `status = 4` in the body, as in step 6, and none of its bytes reach the seller program. The receipt keeps the provider's status in `http_status`, and the certificate's `code` is the provider's status, or `502` after the head of a `200` answer (§12.3).
   After the encoding check, before forwarding any response head or body, call the decoder's `head` once with the provider response headers if a decoder exists. A decoder error here is handled before forwarding the head as a provider error with the refusal certificate (`status = 4`); no provider response bytes or raw provider headers are forwarded. The default method is a no-op for existing decoders.
8. The provider's stream is read without back-pressure from the seller program: a fragment first goes to the parser, then to the delivery buffer (§17). Every fragment that the seller program receives is counted in `response_sha256`; together with the body, the parser receives the response `Head` (§11.2). The state of a running request is what arrived from the provider in the last keep-alive period (§17): `writing` when the last content had visible text or a function call, `thinking` when it had only reasoning, `working` when only bytes without content arrived, `silent` when nothing arrived. The state ends nothing. With `stream = true`, every 10 s the SSE comment `: keep-alive working` or `: keep-alive silent` goes to the seller program while there is no first token, and after it while the state is `silent`. The core writes the keep-alive only between events of the provider stream: while the provider's last event is incomplete, it skips that keep-alive.
9. If the seller program dropped the connection or does not read the buffer, the request to the provider is read to its end (step 11); the receipt gets `complete = false`, and the invoice is issued as usual (overview §8.1, rule 5). The ordinary disconnection of a buyer within a valid deal does not cancel this rule. Whether the invoice is admitted for payment is determined by the terms and the state of the deal on the chain (§13).
10. Consider the response complete (`complete = true`) if the provider finished the body and all bytes were passed to the server of the seller program's connection. On every end of the response, normal or failed, the core first passes every byte it has queued for the seller program's connection, even when the seller program takes them more slowly than the provider sent them because it passes them on to the buyer over the network, and only then concludes the receipt; only a break or overrun by the seller program (step 9), its end of the request (step 11) or the stop on SIGTERM (§6) ends this wait earlier, and the marker bytes that step 11 drops are never queued; `response_sha256` covers exactly the passed bytes.
11. End without a complete answer. The core sets the provider no time: a request runs until the provider finishes or refuses it, its connection breaks, the seller program ends it, or the miner stops or retires its keys. Silence by itself does not end a request. A provider keep-alive is not a token. If the provider's headers have not been passed yet, the answer is an error with the certificate in the body (step 6), `504 provider_timeout` when the seller program ended the request; otherwise a terminal stream error and the end of the stream; the core does not switch to another seller. The core forms the terminal error by the stream format of the plugin (`stream_format`, §11.2): for `OpenAiChatCompletions` this is the chunk `{"error":{"code":"<reason>","message":"…","metadata":{"provider_code":<provider code or null>,"raw":"<provider text>"}},"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}`. The reasons: `ended_by_seller` for a request that the seller program ended; `provider_error` for an error reported by the parser through `Progress::provider_error`; `decode_error` for a decoder error. If the provider's last event is incomplete, the core first ends it with an empty line (`\n\n`), so that the terminal error is an event of its own. A break of the provider connection, or an end of the provider body, after the head of a `200` stream and before the parser has called `Progress::terminated` counts as `provider_error` with, unless the parser has reported a provider error, `provider_code` = null and `raw` = `""`: the core writes the terminal stream error with the refusal certificate (`status = 4` before the first token, `5` after it) and ends the stream. A break after that call adds no terminal error of its own and gives no payable certificate (step 13); a provider error the parser reported still ends the stream with its terminal error. For a `stream_format` with an end-of-stream marker (for `OpenAiChatCompletions` the event `data: [DONE]` or `data:[DONE]` followed by an empty line, with `\n`, `\r\n` or `\r` as every line ending, also those of the empty line before it; as in the plugin's SSE parser, a `\r` ends its line only when a further byte follows it), the core holds the provider's marker, or a beginning of it, back until it has decided on a terminal error. The held bytes count toward the delivery buffer of §17. An event with any further line, such as `id:`, `event:`, `retry:` or a comment, is no end-of-stream marker for this rule, even when the parser reads its data as `[DONE]`; its bytes reach the seller like any other event. Only when the core ends the stream with a terminal error does it drop the held bytes and write the terminal error followed by its own marker `data: [DONE]`, so the stream has exactly one complete marker; otherwise the held bytes reach the seller unchanged. The refusal certificate (`status = 4` or `5`) is included in `error.metadata.certificate` of the terminal error, just as in the body of the `422`, `502` and `504` responses: the buyer client receives it and may pass it to the stream contract (§13); the seller program also sees it in the receipt. The request to the provider is aborted, and the receipt gets a certificate with `status = 4` (before the first token) or `5` (after), and `ended_by_seller = true` when the seller program ended the request; a provider error gives the same statuses. `DELETE /v1/infer?context=<hex32>` ends the seller program's running request of that context with the reason `ended_by_seller` and answers 200 `{}`, also when there is none; the receipt with its certificate stays under §10.7.
12. Wait for the `Outcome` from the parser. After the end of the body, the parser may contact the provider through `Origins`, for example for the response signature; by this time the response to the seller program is already finished. If the seller program ends the request (step 11) or the miner stops first, the core aborts the parser, and the `Outcome` fields in the receipt get `null`.
13. Issue the payable certificate (§12.3), only if all conditions are met:
    - status 200, the provider finished the body itself (`ended_by_seller = false`, no decoder error);
    - the parser returned `terminated = true` and `error = false`;
    - every count of the deal's list is known: the tokens from the parser, `input_tokens` and `output_tokens`, if the list has a token line, and each other count from the place that the text names (M G3); each is less than 2^32;
    - `cached_tokens`, `write_short_tokens` and `write_long_tokens`, each 0 when the parser returned none, are together not more than `input_tokens`;
    - `model_reported` equals the selected exact API model or its measured adapter's qualified reported-ID relation under §4, and the complete ordinary terminal receipt fits §12.2 without truncation of required provider metadata.

    `complete` is not a condition. The receipt gets `certified = true` and a `certificate` with `status = 1`, or `6` if the parser returned `malformed = true`; otherwise `certified = false`, and the `certificate` carries status 4 or 5.
14. Store the receipt (§12.2) and release the slot.

A request has no time of its own (step 11). The Unix timestamps in the receipt are informational. The intervals `first_token_ms` and `generation_ms` of the certificate are measured with the guest kernel's monotonic clock, not by subtracting guest clock stamps. No trusted hardware counter such as TSC or SecureTSC is required, and the image does not refuse to start without one (owner's decision of 2026-11-09). The guest clock is kept on the chain's time instead, without passing the stream of blocks into the TEE: the seller program, which runs in the same TEE, sets it from the blocks it reads (`TEE_Market.md` P13). These intervals describe the miner's observation; they do not prove the time inside the provider or the delay seen by the buyer.

**Concurrency.** Independent tools, contexts, deals and profiles progress concurrently. Core admission atomically reserves actual global/profile request slots and context and releases the slot on actual completion. Core retains the receipt under §10.7, not as sealed durable state. The measured seller owns deal numbers, financial admission and retained certificates under M P8/P10/P11/P12; release financial exposure only on P10 terminal condition, not response completion. No request waits for another deal's provider/chain/TLS I/O. Preserve per-profile session isolation, the pre-admission receipt-free 503 and immediate certified 429 once terminal space is reserved, and §17 limits; internal synchronization is implementation choice.

How much one vCPU withstands is measured by the `bench/` stand (§18); the local measurements are in `bench/README.md`.

**Actual CVM capacity.** 256/vCPU is only the hard implementation ceiling, not sellable or measured capacity. Establish one conservative C_local for the actual admitted image and CVM resource configuration using the full miner + measured seller path qualified in §18.8. The admitted measured implementation uses the matching qualified local cap (or lower); qualify the actual supported CVM shape and workload in the existing release acceptance, not an owner-supplied number. No positive production cap from an unqualified shape. The running measured core checks it against the actual guest's available CPU/quota, RAM (including kernel and all co-resident tools), network/connection and descriptor limits. Confirm sustainable operation in the actual running CVM with the existing qualification/real requests across the selected provider/model mix (§10.9); use the lower demonstrated local bound, not a linear extrapolation from another host or from provider limits. Until the matching hardware/load qualification exists, do not claim that ceiling as production capacity. Count other local work, probes, TLS connections, parsing and response delivery, receipts and pending certificates, chain/attestation and seller operations; preserve the existing 70% sustained CPU acceptance target with adequate non-CPU headroom. The measured release qualification §18.8 records the matching per-CVM total receipt/pending-effect byte and entry budgets, buffer byte budget and simultaneous connection/FD budgets together with C_local; production applies those measured bounds or lower (zero new admission without a matching qualification). Reserve room for the original receipt and required terminal bookkeeping before admitting work; count retained completed receipts and open connections even after request completion. Release the corresponding reservation only when the actual record or connection is removed; do not evict an unresolved original to free capacity. Bound total live memory/buffers, pending receipts/effects and connections, not merely per-request maxima; reserve actual required bounded resources before accepting them; terminal-record exhaustion uses the receipt-free 503 gate, execution-slot exhaustion with retained terminal room uses the certified 429 in step 2. A slow buyer, request burst or full pending state must not exhaust the guest or starve unrelated streams, settlement or chain observation. Reduce sellable capacity and stop adding work on observed resource pressure, lost qualification or changed effective resources; withdraw/reconcile offers under P8, preserving original obligations. Increase only after renewed successful qualification. The existing status/slots and P8 admission carry the qualified execution limits and the measured buyer socket allowance (§9.1); the whole CVM budget must include all other sockets, not merely subtract one per active request and ignore background or idle sockets. Measure actual limits, not an owner-supplied number; no new on-chain field, quota service, benchmark oracle, timer or mandated thread/lock topology.

The seller program learns about certification from the receipt (§10.7). The HTTP status alone says nothing about it.

### 10.7 `GET` and `DELETE /v1/receipts/{request_id}`

`GET`: response 200 is an envelope (§12.1) with the receipt (§12.2). If the request is still running, the method waits for it to finish. This happens when the parser, after the end of the response, still contacts the provider (§10.6, step 12). Only the originating tool may GET or DELETE an ordinary receipt. Any configured tool may GET a retained probe receipt; every tool DELETE of a probe receipt returns 404. A receipt is kept, and each read gives the same envelope, until its seller program deletes it: `DELETE` answers 200 `{}`. `DELETE` of a running request's receipt also ends the request (§10.6, step 11). Delete only after successful capture under M P12 or proved termination. A failed PUT retains the full receipt. Handoff waits for original financial/evidence obligations to resolve, not completed probe receipts. A read that ends without a complete answer, for example on a broken connection or a cut body, is repeated at the seller program's next read of its event view (`TEE_Market.md` P10). Each probe member receipt (§10.9), which has no seller program, is kept until the successor group of the same (provider, canonical model) finishes or its local grant/model is removed or deselected with no remaining paid demand or unresolved commitments; its tool `DELETE` gives `404`. On authenticated local endpoint/model removal or effective deselection after remaining demand/commitments resolve, release completed probe receipts and their retention reservations for the removed pairs; stop affected probe work and release any late terminal probe receipt at actual completion, rather than retaining it for a successor that cannot run. A re-added pair does not revive an old probe or qualify from it. Seller-owned and protected evidence receipts retain their separate settlement/custody rules. If there is no receipt, or it belongs to another seller program: `404`.

`GET /v1/receipts/by-context/{context}` takes the 32-byte context (M G1) in hex and no query. For the one retained request of the calling tool with this context, running or finished, it answers 200 `{"request_id":"<32 hex digits>"}`; without one 404, and with more than one 503. It names no probe. After a restart the seller program asks it for each request that it had admitted and not finished, reads the receipt under the returned id and goes on with M P12. For a request whose bill it already saved it only takes the receipt up again, to delete it. A request without a receipt keeps its reserved money under M P10.

### 10.8 The request certificate

The miner issues one TMU5 per admitted request in the receipt (§12.3). Capture it under M P12 before deleting the receipt.

**`POST /v1/invoice`.** Only the measured market seller on its own tool socket may ask for a signature. The binary body is stream[64], model_hash[32], count:u16le and count pairs of n:u64le and the original TMU5, whose length its number of used lines gives (§12.3), in M P12 order. Accept exactly 1 to 1,024 pairs. Reserve that body in the shared §10.6 budget.
Check every TMU5 preimage, signature under this instance's `sign` key, G1 context, model, distinct positive number and M S2 row conditions. Require the exact §12.3 magic and public key. Require either answers only (statuses 1 and 6) or refusals only (statuses 3 to 5). Reject mixed bodies, probes, cross-deal substitutions, replays within the body and unsafe count products. Reject any other body with `400 malformed` and a foreign tool with `403 forbidden`. Derive the G12 list solely from these originals. Return `200` with the raw 64-byte G4 signature. Never sign a supplied list or hash.

### 10.9 Channel probe

After user credential activation discover the provider's models through the qualified shared API (§4). At the ordinary activation, config application, failure/recovery, status retry and renewal triggers perform the existing bounded streaming probe for each selected usable endpoint/model pair only after applied seller/config and the live P8 claim below, with zero context under §10.6. Certificate status 2 is never invoiced or mined. The probe asks a question from the probe task list and declares no function. Each task asks for an answer of 200 tokens and sets that output limit. A group that raises the level repeats the question and output limit of the pair's reference probe that ran alone. Check actual model, terminal usage, credential usability, TTFT and speed. A single probe proves only current availability. The measured seller chooses a proposed total upstream concurrency from applied P2 demand and eligible additional demand from existing paid deals; a first unknown pool starts at one. Use the existing seller/core socket and P8/§10.10 reservation ordering: the seller claims the additional probe slots against its current live reservations and competing allocations before authorizing the core to start that group. The claim shares the actual P8 pool, not another capacity ledger. A sale_capacity snapshot sizes a proposal only; it is not a claim or permission to launch. The core confirms actual bounded local resources and the current provider/pair/credential and known shared quota before launching. If the live claim or actual resources cannot be established, defer. Hold the claim until the group's actual terminal outcome; reconcile unknown outcomes before reuse. No new public endpoint, owner knob or on-chain call; internal synchronization is implementation choice. Bound the number of ADDITIONAL probes by truly unpromised local headroom; count overlapping actual eligible ordinary work once toward the total demonstrated upstream level. `deals` caps sale reservations, not extra requests within a paid deal or the total trial level. Ordinary admissions/offers stay at the prior qualified bounds until actual overlapping successful work demonstrates the proposed level, with correct usage, acceptable speed and sustained guest headroom under current shared quota/generation. At most one active probe group per pair (one ordinary recovery probe is a group of one); a new claim for the pair ends a group of which no member has a response head from the provider. Such a claim comes after 15 s, the next after 30 s, then 45 s and so on, without a last one. The check of a stored provider credential that had no answer is repeated after 1 s, 2 s, 4 s and so on, at most 30 s apart, without a last one. Give each admitted member its own status-2 certificate and receipt. The existing per-model probe entry represents the current group, ok=false while pending or after failed group; ok=true only once all required members and the actual overlap/qualification checks pass. The speed is the sum of `output_tokens` over the group's certificates divided by the sum of their `generation_ms`, which includes the wait for the first token. It is acceptable at 10 tokens per second or more and, for a group that raises the demonstrated level, also at half or more of the same quotient of the pair's latest certified probe that ran with no other request at its provider; a pair without such a probe runs one first, and the members of the group repeat its task. Never promote from the last successful member alone. On failed/stale trial retain only still-demonstrated capacity, reduce/defer and retry at the next existing trigger. After the first, second and third failed group in a row the pair's next one waits 1, 5 and 15 s, and after each later one 60 s, or 600 s if a group of the row cost the seller money: the provider sent a token or a token count to a member. A pass, a config application, a new credential and a lower level of the host end the row. Use the lower of actual demonstrated upstream capacity, applicable authenticated provider/account limits (including rate/token/balance) and independently qualified C_local. The §18.8 test-only stand may exercise higher tentative local concurrency under the actual physical CPU/memory/FD/buffer limits; production does not raise C_local from short probes alone. No positive production cap from an unqualified shape. Short probes do not establish sustainable long-response, short-request or worst-case buffer capacity. Revalidate at credential/config/actual route changes, quota/429, failures and before signed expiry. On invalidation stop new admissions and withdraw affected offers; reallocate only after P8 original commitments resolve. A miner 429 busy or receipt-free 503 does not prove upstream failure. A failed or pending probe never authorizes an increase of qualified capacity or sale reservations beyond still-valid prior qualification. Start qualification automatically for each configured model under M P8, independently of old deals and of deals, endpoints or models that cannot be resolved.

### 10.10 `POST /v1/offer`

The measured seller owns P8 reservations; miner signs only the exact allocated offer. Body: {"book":"<hex64bytes>","wallet_pubkey":"<hex32>","rates":"<hex of the bytes of M G12>","provider":"<canonical HTTPS endpoint>","model":"<exact API model ID>","add_slots":<u32>,"slot_backing":<u128>,"expires_at":<u64>,"boost_previous_signed_at":<u64>,"boost_through":<u64>}. Exact JSON integer lexemes, not floats. Validate widths, the rates under M G3, endpoint grant, exact discovered model, actual verified TLS/qualification, positive backing, expiry greater than signed_at and, for a protected offer, no later than the end of its evidence; the measured seller itself takes the K1 Book of the model and an expiry no later than its registration's (M P8); add_slots may be zero for renewal. Boost fields both zero or exact prior version and completed past interval under B §2. Only the measured seller may authorize market signing and it must have reserved incremental slots across all Books before signing. Build the M G10 preimage with signed_at from P13 chain time; answer 200 {"signed_at":<u64>,"offer_sig":"<hex64bytes>"}, strict Ed25519 over SHA-256(preimage). Refuse invalid inputs, an endpoint without a grant and a model that was not discovered included (`400 malformed`), or missing current authority (`503 not_ready` without chain time, the seller program's wallet key, a live session of the endpoint or a passed qualification of the model). A protected offer whose evidence shows no protected route of this endpoint and model gets `422 rejected_by_plugin`, and the seller program sells the model as ordinary inference with its next offer. No miner chain reader or financial accounting; trust only the actual measured seller socket, not arbitrary tools or owner data.

### 10.11 `POST /v1/handover`

The miner gives a deal's buyer its configured endpoint without publishing it. This endpoint is tool-only,
like §10.10. Body: `{"stream":"<hex64 bytes>","buyer_box_pubkey":"<hex32>"}`; missing, extra or malformed
fields give `400 malformed`. Take `address` only from the accepted seller `config` whose sequence the measured seller has actually applied (§9.1/10.4, market P2), never from
this call: ASCII `<host>:<port>` of at most 283 bytes, in the form of P2, else `400 malformed`; missing config
gives `503 not_ready`, as does a missing, invalidated or different applied config_seq in the measured seller's existing status observation. An unapplied replacement cannot be signed for a buyer.
Rejection at §9.4 preserves the previous accepted `config`, address and sequence. No second owner setting or persisted config ledger.
Encrypt its exact bytes with HPKE (RFC 9180) base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
ChaCha20-Poly1305, to `buyer_box_pubkey`, with fresh encapsulation, empty AAD and
`info = "tee-market/v1/handover" ‖ 0x00 ‖ stream address` (64 raw bytes).
If the encapsulation fails, as RFC 9180 requires for a `buyer_box_pubkey` that gives an all-zero shared secret,
the answer is the void handover: `enc` of 32 zero bytes and `ciphertext` of 16 zero bytes, so a bad buyer key
costs the buyer, not the seller (market S9, C2).
Sign `SHA-256("tee-market/v1/handover" ‖ 0x00 ‖ stream address ‖ enc ‖ ciphertext)` with the miner's `sign`
key (Ed25519). Answer 200 `{"enc":"<hex32>","ciphertext":"<hex>","miner_sig":"<hex64>"}`;
`ciphertext` includes the 16-byte authentication tag. The seller program reads the
stream and key from the deal's `tee.stream.deployed` event; the miner does not read the chain. The seller
wallet sends these bytes to the stream contract, which verifies the signature, and pays gas (market P16, S9); the buyer verifies and decrypts
before connecting (C2, C3).

### 10.12 `PUT /v1/tool/state` and `GET /v1/tool/state`

Gives each seller program one sealed byte string of its own, so it keeps its TLS key, its pending results and signed calls and the secrets of its sandboxes across a restart; it
rebuilds the rest from the chain (`TEE_Market.md` P3, P8, P10). `PUT` replaces the seller program's state with the request body,
seals it (§6.1) and answers 200 `{}` after the seal is written, or at once
when the miner does not seal; a state that the sealed state cannot hold gives `413 too_large` (§6.1), and a failed write `500 internal`. `GET` returns the last stored bytes, or
`404 not_found` if none. Only that seller program reaches its own state through its socket (§6).

### 10.13 `PUT /v1/tool/admitted`

The market seller alone may install authenticated views over its existing exclusive tool socket (others 404). Release/policy body: {"releases":[{"release_id":"<hex32>","measurements_sha256":"<hex32>","retire_at":null},...],"critical_at":<u64>,"transfer_critical_at":<u64>,"chain_time":<u64>,"valid_until":<u64 or null>,"policy_selection":"<hex32>"}; times are chain seconds. Encode every native u64 field exactly using the integer-lexeme convention of §10.10, including retire_at and valid_until; no float conversion or 2^53−1 cap. Each retire_at is null or actual K3 cutoff. policy_selection identifies the exact authenticated applicable K4 selection (not its timestamp alone). The measured seller derives both marks and earliest known upcoming applicable K3/K4 policy/retirement cutoff under P13/P17. valid_until is that exclusive cutoff, or null if none is known. Core uses P13 forward-only effective chain time and guest elapsed time subject to §16's host limitations. At export and commit require a current successful P13 decision after the respective transfer phase began, supplied on the existing socket at the next ordinary chain observation; failed read/synchronization or unresolved replacement selection withholds authority. The measured seller clears transfer authority with the exact existing socket body {"release_view":null}; this never changes installed destruction mark, remembered cutoffs, or other ordinary admission. A new valid decision is required to resume. No arbitrary new freshness duration. A stale/rejected update never renews authority. Stop handoff at a known cutoff or if sign_mark is below transfer_critical_at; both own and peer admission must be verified, including known cutoff. policy_critical_at is the latest effective critical policy included in the running image's compiled rules; require compatibility with the actual selected policy and mark. Destruction critical_at alone may lag for drain. For a lower/equal mark do not regress the stored mark; a stale view returns 200 with no change, not renewed permission. A same-time distinct authenticated selection is not treated as identical. No handoff before a current view; retry failed updates on next P10 read.

The local public appraisal opening for a handoff source is installed on this same socket using {"local_release":"<hex32>","measurements":"<base64 exact K3 bytes>","collateral":"<base64 exact native typed collateral bytes>"}; validate digest against current K3 view and fresh own report at transfer, never import an authority mark from those bytes. The operator already has the original raw vendor collateral under M P2; if the on-chain path uses a cache key and the original is not retrievable, supply fresh raw collateral for local appraisal through existing seller/config (raw material may coexist with the optional on-chain cache key for this purpose), using the complete encoded evidence-body allowance of §17 only for this raw local appraisal opening; retain the sealed-state bound. No pre-bound owner or local opening required for B to start; B receives its own public pair in import/start.

The existing §10.13 socket installs K3/K4 authority and the nonsecret sale_capacity observation of §9.1, and carries the existing live P8 probe claims under §10.9. Remove the N2 provider/profile/pair update bodies, version, cutoffs and chain reader for inference membership. The core owns exact authenticated owner grants, local credential generations, actual verified TLS/discovery and live qualification; the seller uses the resulting existing profile status and its applied config. Invalidation from grant removal/replacement, local selection, actual route/credential failure or release/policy cutoff stops new/unsent work and releases retired probe retention under §10.7; already executed work retains original settlement. X6 uses the original pinned actual live route and current policy checks, not another N2 or per-pair authorization counter. No new public endpoint.

## 11. Provider plugins

### 11.1 Division of responsibilities

| Core (shared code) | Plugin (provider code) |
|---|---|
| profiles, models, `request_overrides` | the format of the request body, the place of the model and of the stream flag |
| network client, TLS, origins, limits | authorization (keys, tokens, request signatures), the choice of the origin, the resource host and the path |
| receiving secrets: HPKE, signature, `seq` | the meaning of the credentials: how to obtain a working key or token and when to refresh it |
| the response stream to the seller program, hashes, abort | the response parser: id, model, usage, error, end flag, the provider's response signature; a decoder, if the provider encrypts the response or the request carries a secret of the session (§11.2, rule 2) |
| the certification decision | mapping the provider's usage to input, cached, written and output tokens (§11.2, rule 7) |
| receipts, certificates, reports, signatures | spend data and its scope; verification of the provider's TEE evidence and the reference to it |

The plugin does not open connections itself: all network traffic goes through the core and only to the origins of its profile. The plugin does not see the miner's keys and signs nothing on behalf of the miner.

### 11.2 The plugin interface

The crate `tee-miner-provider-api`:

**Operation identity.**

The provider interface has a request-scoped `OperationHandle`, passed to
`prepare`. Before provider preparation, the core creates the
random 16-byte request identifier and derives:

```text
operation_id = SHA256(ASCII("tee-miner/v2/operation") || NUL
                      || original_miner_pubkey[32] || request_id[16])
```

It fixes tool, context, profile, model, original request hash, owner/binding and
the original session reference before provider work. Replacing a profile's
session affects subsequent requests only.

The interface is shown below. `OperationHandle` carries the operation identity defined above: before provider work the core fixes `operation_id` and the original session of the request (§10.6, step 4) and passes them to `prepare`. `OperationHandle::new(operation_id, original_session)` creates it, and `snapshot()` returns `operation_id` and `original_session`, a `SessionRef` of the session's `key_origin` and `key_id`.

```rust
use async_trait::async_trait;
use bytes::Bytes;
use futures_core::Stream;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde_json::value::RawValue;
use std::{any::Any, collections::BTreeMap, pin::Pin};
use zeroize::Zeroizing;

/// The part of the profile that the plugin sees.
pub struct Profile {
    pub id: String,
    pub origins: BTreeMap<String, String>, // name → https://host[:port] or https://*.suffix[:port]
    pub params: serde_json::Value,
    // `region`, `data_policy` and `request_overrides` of §4. `region` and `request_overrides`
    // are informational local metadata, not on-chain admission or verified retention claims; `data_policy` is `None` where unsupported and in
    // profiles from outside it: those of the deployment module's console plugins and AMD KDS (§22).
    pub region: Option<String>,
    pub data_policy: Option<String>,
    pub request_overrides: Option<serde_json::Value>,
}

pub struct ModelEntry {
    pub canonical: String,
    pub provider_model: String,
}

pub enum KeyOrigin {
    Miner,    // the key was issued inside the miner; apart from the provider, nobody knows it
    Operator, // the key was passed by the operator
}

/// The result of `activate`. The core does not read `state` and issues nothing from it.
pub struct Session {
    pub key_origin: KeyOrigin,
    pub key_id: Option<String>,            // the public identifier of the key at the provider
    pub state: Box<dyn Any + Send + Sync>, // plugin state: keys, tokens and their lifetimes, the account id, verified evidence
}

/// A request to a profile origin.
pub struct Request {
    pub origin: String,            // a name from `Profile::origins`
    pub subdomain: Option<String>, // the first label of the host; only for an origin of the form https://*.suffix
    pub method: Method,
    pub path: String,              // path and query; starts with '/'
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Vec<u8>,
}

/// The stream format in which the core forms the keep-alive and the terminal error (§10.6, steps 8 and 11).
pub enum StreamFormat {
    OpenAiChatCompletions, // an SSE keep-alive comment; a chunk with `error` and `finish_reason: "error"`
}

/// An error reported by the provider.
pub struct ProviderError {
    pub provider_code: Option<u32>,
    pub raw: String, // the provider's text
}

/// Response progress events that the parser passes to the core as it reads the body.
pub trait Progress: Send {
    /// A fragment of the response content has arrived; service events do not count as content.
    fn content(&mut self);
    /// The provider reported an error with a stream event or a body field.
    fn provider_error(&mut self, error: ProviderError);
    /// The parser has read the end of the response in the provider's protocol (rule 9).
    fn terminated(&mut self);
}

/// The status, headers and TLS certificate of the response.
pub struct Head {
    pub status: u16,
    pub headers: HeaderMap,
    pub peer_certificate: Bytes, // the DER of the leaf certificate of the connection over which the response came
}

/// A request to the provider, assembled by the plugin.
pub struct Prepared {
    pub request: Request,
    pub stream: bool,
    /// A transformation of the response body and its `Content-Type` before the tool, for example
    /// E2EE decryption or the replacement of a secret (rule 2).
    /// `None` means the tool receives the provider's bytes as they are.
    pub decoder: Option<Box<dyn Decoder>>,
    /// Parsing of a response with status 200.
    pub parser: Box<dyn Parser>,
}

pub trait Decoder: Send {
    /// The provider's response head, before any body byte; an error is a decoder error.
    fn head(&mut self, headers: &HeaderMap) -> Result<(), PluginError> { Ok(()) }
    fn decode(&mut self, chunk: Bytes) -> Result<Bytes, PluginError>;
    fn finish(&mut self) -> Result<Bytes, PluginError>;
    /// The provider's `Content-Type` as the tool receives it; `None` forwards no `Content-Type`.
    fn content_type(&self, value: HeaderValue) -> Option<HeaderValue> { Some(value) }
}

/// The decoder of rule 2 for a secret of the session.
pub struct SecretRedactor { /* the secret in `Zeroizing` and the held end */ }

impl SecretRedactor {
    /// `None` for a secret that is empty or has a line ending.
    pub fn new(secret: &[u8]) -> Option<SecretRedactor> { /* … */ }
}

impl Decoder for SecretRedactor { /* rule 2 */ }

/// The response body in the form in which the tool receives it.
pub type Body = Pin<Box<dyn Stream<Item = Bytes> + Send>>;

#[async_trait]
pub trait Parser: Send {
    /// Called once, at the same time as the body is passed to the tool. While reading,
    /// it reports the content and errors to the core through `progress`. After the end of the body it may
    /// contact the provider through `net`, for example for the response signature.
    async fn parse(&mut self, net: &Origins, session: &Session, head: &Head, body: Body,
                   progress: &mut dyn Progress) -> Outcome;
}

/// What the parser extracted from the response.
pub struct Outcome {
    pub terminated: bool,                  // the provider's protocol confirmed a complete response
    pub error: bool,                       // an error in the body, or an unconfirmed binding to the evidence
    pub malformed: bool,                   // the command for the buyer's application in the response cannot be parsed (§10.6, step 13)
    pub upstream_id: Option<String>,
    pub model_reported: Option<String>,
    pub usage: Option<Box<RawValue>>,      // the provider's usage, byte for byte
    pub input_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,        // of input_tokens, read from the provider's cache; 0 if it does not report
    pub output_tokens: Option<u64>,
    pub answer: std::collections::BTreeMap<String, serde_json::Value>, // the values at the places of the answer that the deal's text names (M G3)
    pub provenance: Option<Box<RawValue>>, // a reference to the provider's verified TEE evidence
}

pub enum SpendScope {
    Key,     // the spend of the working key
    Account, // the spend of the whole account
}

pub struct Spend {
    pub scope: SpendScope,
    pub data: Box<RawValue>, // the provider's response, byte for byte, with a secret replaced (rule 2)
}

pub enum PluginError {
    BadCredential(String), // → 400 bad_secret
    BadRequest(String),    // → 422 rejected_by_plugin
    Provider(u16),         // → 502 provider_error; the provider's status
    Transport(String),     // → 502 provider_error
    Timeout,               // → 504 provider_timeout
}

/// The network for the plugin: only the origins of its profile.
pub struct Origins { /* the core client (§11.4) and the profile origins */ }

pub type ProviderBody = Pin<Box<dyn Stream<Item = Result<Bytes, PluginError>> + Send>>;

impl Origins {
    /// A non-streaming request: the response body at most 4 MiB.
    pub async fn send(&self, request: Request) -> Result<(Head, Bytes), PluginError> { /* … */ }
    /// `send` of a request that changes nothing at the provider: without an answer it is sent again
    /// beside the open one, after a pause of 1 s that doubles each time, without an end; the first
    /// usable answer counts.
    pub async fn read(&self, request: Request) -> Result<(Head, Bytes), PluginError> { /* … */ }
    /// A streaming request with no time or body bound of its own: the core uses it for the
    /// inference request (§10.6, §17) and the VCEK lookup (§22.4), each under its own bounds.
    pub async fn send_stream(&self, request: Request) -> Result<(Head, ProviderBody), PluginError> { /* … */ }
    /// The miner's `sign` public key; no secret key is available to the plugin.
    pub fn miner_pubkey(&self) -> &[u8; 32] { /* … */ }
}

#[async_trait]
pub trait ProviderPlugin: Send + Sync {
    /// The name for the profile's `plugin` field.
    fn name(&self) -> &'static str;

    /// The format of the plugin's response stream; the core forms the keep-alive and the terminal error in it.
    fn stream_format(&self) -> StreamFormat;

    /// Check of the profile's `origins` and `params` at start; an error stops the miner.
    fn check_profile(&self, profile: &Profile) -> Result<(), String>;

    /// The operator's credential (the plaintext of the secret) → a session.
    async fn activate(&self, net: &Origins, profile: &Profile,
                      credential: Zeroizing<Vec<u8>>) -> Result<Session, PluginError>;

    /// The tool's body after `request_overrides` → a request to the provider, a decoder and a parser.
    async fn prepare(&self, net: &Origins, profile: &Profile, session: &Session,
                     model: &ModelEntry, body: serde_json::Value, stream: bool,
                     cache_long_s: u32, operation: OperationHandle)
                     -> Result<Prepared, PluginError>;

    /// Whether the plugin serves operations beside chat (§11.3); the default is no.
    fn operations(&self) -> bool { /* false */ }

    /// `prepare` for a call of such an operation, or for a chat call that the text of a deal counts.
    /// The default refuses it.
    async fn prepare_call(&self, net: &Origins, profile: &Profile, session: &Session,
                          model: &ModelEntry, call: form::Call) -> Result<Prepared, PluginError> { /* … */ }

    /// Spend by the provider's data; `None` means the provider does not give it.
    async fn spend(&self, net: &Origins, profile: &Profile, session: &Session)
                   -> Result<Option<Spend>, PluginError>;

    /// The body of a channel probe (§10.9) in the provider's native format: the messages of its task
    /// and the output token limit in the format's native field.
    fn probe_body(&self, messages: serde_json::Value, limit: u32) -> serde_json::Value;
}
```

| Method | When the core calls it | What the core does with the result |
|---|---|---|
| `check_profile` | at start, for every profile of the plugin | an error means exit with code 1 |
| `stream_format` | when forming the keep-alive and the terminal error (§10.6) | selects the format of the stream's service events |
| `activate` | `provider_credential` (§9.4) | stores the session; an error gives `400`, `502` or `504` |
| `prepare` | `POST /v1/infer`, step 5 | sends `request`; an error gives `422`, `502` or `504` |
| `Parser::parse` | a response with status 200, at the same time as the body is passed to the seller program | decides on certification (§10.6, step 13) and writes the receipt |
| `spend` | `GET /v1/purchase-report` | signs the report; `None` gives `409 unsupported` |
| `probe_body` | channel probe body for each selected endpoint/model only when admitted under §10.9 | existing protocol-native bounded probe |
| `respell` | step 6 of §10.6, after a `400` or `422` | another spelling of the request, or none |
| `context_lengths` | after a later probe group | the context lengths of §11.3 by model id, or none |
| `account_empty` | after a probe refused with `401`, `402`, `403` or `429` | whether the provider names the account or the key as used up (§11.3) |

**Session.** `Session::state` is the plugin's state; the core does not read it. It holds everything needed for requests: the working key, the key pair for signing requests, the token and its lifetime, the account id, the provider's verified evidence. `prepare` is called in parallel, so the plugin keeps the mutable parts, the token that must be refreshed and the evidence cache, with correct isolation and concurrent safe refresh. No provider network wait may block unrelated work; the implementation chooses synchronization. The plugin gets its state through `downcast_ref`.

**Request and response.** `Request` describes both the inference request and an auxiliary request through `Origins::send`. `Head` gives the plugin the response headers and the certificate of the TLS connection. The certificate is needed by a plugin that checks that the response came over a connection with the TLS key from the provider's evidence.

**The parser** is created by `prepare` for each request, so the parser knows its request: the body, the nonce, the selected provider instance. The decoder and the parser of one request may share state. For example, the provider signs the bytes on the wire, the decoder computes their hash, and the parser verifies the signature.

Rules for the plugin:
1. The network is only `Origins`. The plugin opens no sockets, files or processes and leaves no background tasks after a call; the parser finishes its requests before it returns the `Outcome`.
2. Credentials and secrets from `Session::state` are kept in `Zeroizing` and go only into requests to the profile's origins. They do not get into the `Outcome`, errors, logs, the response to the seller program or `Spend::data`. A provider can return a secret of its request in a response, for example an error text that echoes the key. So a plugin whose request carries a secret from `Session::state` returns from `prepare` the decoder `SecretRedactor` for that secret, which replaces every whole occurrence of it with `[REDACTED]` in the body and in the `Content-Type` that it returns, and its `spend` replaces every whole occurrence in `Spend::data` the same way. `SecretRedactor::new` gives `None` for a secret that is empty or has a line ending, and `prepare` then fails. The decoder holds back the end of the last unfinished line of the bytes received so far, the bytes after the last `\n`, `\r` or replaced secret, at most the secret's length minus one byte, until the next fragment; `finish` returns the held end, which is shorter than the secret. A secret has no line ending, so a secret split between fragments begins in the held end, and the end of a complete event is never held back. How many bytes wait depends only on the line endings, the replaced secrets and the secret's length, not on the secret's bytes, so the fragment ends that reach the seller program do not tell whether a text begins the secret. The parser reads the body after the decoder, so the core cuts `raw` (§8.2) to 1 KiB only after the replacement. A decoder cannot find a secret in encoded bytes, so the core asks for `Accept-Encoding: identity` (§11.4) and forwards no response with a `Content-Encoding` other than `identity` or a `Transfer-Encoding` other than `chunked` (§10.6, step 7).
3. The parser and the decoder do not panic on any bytes. A non-streaming body is parsed up to 16 MiB; if it is larger, `terminated = false`.
4. The parser is deterministic: for identical headers, response bytes and responses to its own requests through `Origins`, it returns an identical `Outcome`.
5. A plugin that verifies the provider's TEE evidence refuses in `prepare` if the verification fails. It may not send the request and return `provenance: null`. If the provider binds every response to the evidence, by a TLS key or by a response signature, and the binding is not confirmed, the parser returns `error = true`.
6. The model is set by the plugin: the profile's `provider_model`. Body fields that let the provider choose another model (fallback models, automatic selection) are removed by the plugin or by the profile's `request_overrides`. `model_reported` is the model that the provider named in the response; if it did not name one, `None`, and the response is not certified. If the provider reported a model substitution without naming the actual model, the parser returns `error = true`.
7. `input_tokens` are all input tokens of the response, including those read from the cache and those written to the cache; `cached_tokens` are the part of them read from the cache, 0 if the provider does not report them; `output_tokens` are all output tokens, including reasoning. If the provider counts the parts separately, the plugin adds them up. `write_short_tokens` and `write_long_tokens` are two other parts of `input_tokens`: those written to the cache. A written token is long if its lifetime is known and equal to the `cache_long_s` of the call (§10.6; 0 if absent and for a probe). Every other written token is short, also one whose lifetime is not known. The lifetime is the one that the response names, else the only one that the request names as the plugin sent it. Both numbers are 0 if the provider reports no writes.
8. An error that the provider reported with status 200, by a stream event or a body field, gives `error = true`.
9. `terminated` is the end flag from the provider's protocol: `data: [DONE]`, a final event (`message_stop`, `response.completed`) or, if there is no such event, the finish reason in the last chunk.
10. `malformed`: the response contains a command for the buyer's application (a function call), and its name or parameters cannot be parsed by the provider's format; a response without commands gives `false`. A corrupted command does not make the response an error: the certificate gets `status = 6` and is paid.

**Response progress events.** The parser reports the progress of the response to the core through `Progress`. `content()`: a fragment of the response content has arrived: text, reasoning or a part of a structured response for a function call of the buyer's application. Service events, namely SSE comments, a chunk with only a role, and a chunk with `usage` without content, do not count as content. `provider_error(ProviderError)`: the provider reported an error with a stream event or a body field; the parser then returns `error = true`. The first `content()` sets `first_token_ms`; `provider_error` gives status 4 before the first `content()` and 5 after. For a non-streaming response, the parser calls `content()` once, when the body has been parsed; `first_token_ms` is then equal to `generation_ms`. Only the parser counts tokens; there is no second counter in the core. `Progress::terminated()`: the parser calls it as soon as it has read the end of the response in the provider's protocol (rule 9: `data: [DONE]`, a final event such as `message_stop` or `response.completed`, or the finish reason in the last chunk). The core uses it only to decide how the stream ended (§10.6, step 11). Every plugin calls it; a plugin that never calls it gets every `200` stream ended as `provider_error`.

`stream_format` is the format in which the core forms the keep-alive and the terminal error (§10.6, steps 8 and 11). For now one format is defined, `OpenAiChatCompletions`; a new format is added to the core together with the plugin that uses it. A format fixes the keep-alive, the terminal error and the end-of-stream marker that the core writes; the end of the provider's protocol comes from the parser (`Progress::terminated`). `probe_body` contains the output token limit of §17 in the format's native field (`max_tokens` in OpenAI-compatible APIs); the core does not check it. A `prepare` error or an error before the response headers gives a certificate of `status = 4` in the body of the `422`, `502` or `504` response.

### 11.3 Connecting an inference provider

The measured production binary contains one reusable OpenAiChatCompletions adapter. The owner's authenticated exact base URL/key supplies a compatible endpoint without a provider-specific crate, static profile, new image, measurement, registration or chain approval. Existing ProviderPlugin/Session/Origins/Outcome interfaces suffice. No new extension system.

For a compatible standard endpoint use Bearer authentication with the user's key, GET <base_url>/models (the id of each entry of the authenticated data array, or of the body if it is that array), POST <base_url>/chat/completions with pinned provider_model, one result (n=1), preserve the requested stream mode; for streaming request final usage with stream_options.include_usage where the qualified protocol requires it, for non-streaming parse the original JSON usage and terminal outcome. Parse the actual model, response id, valid terminal signal and actual input/cached/output usage under §11.2. Use prompt_tokens, completion_tokens and prompt_tokens_details.cached_tokens where present; a provider-specific alternative is allowed only if its meaning is explicitly qualified in the existing measured adapter, never a caller-controlled expression or arbitrary JSON parser. Reasoning already included in completion_tokens is not counted twice. Unknown/missing/ambiguous usage, substitution or unqualified route cannot certify paid work. Pin the actual granted base URL and exact discovered API model, enforce measured protocol/usage rules, never allow request data to redirect credentials or change the selected model. No dynamic executable code.

The same adapter serves every other operation of an offer's text (M G3): it sends the request to <base_url><operation> with the provider's name of the model in the place of the market's, passes the answer on unchanged and keeps of it only the values at the named places. In the usual way a line of tokens is counted from the provider's usage; pictures by `/data` of the answer, else `/n` of the request, else 1; film and sound out by `/seconds` or `/duration` of the request; sound in by `/usage/seconds` or `/duration` of the answer; characters by `/input` of the request; a request as 1. A text that states other places replaces them. For a `job` the adapter reads the id in the first answer, asks for the state at the provider's own pace until it names a last one, and fetches the result with the same key; a failed or unreadable reply to this question says nothing about the job.

Discovery automatically reads models and available metadata from the actual authenticated endpoint. GET /models does not universally return commercial terms, actual quota or prices. Accept documented authenticated metadata/headers where available; otherwise use operator offered context/prices where M P2 permits, never invent cost or treat unknown quota as unlimited. The common API does not require automatic spend-report support; return 409 unsupported when unavailable. Qualify actual endpoint/model, usage and concurrent capacity (§18). No Parameters write for any new endpoint/model. Model discovery alone does not qualify capacity or protected processing.

The adapter knows these other spellings of one request: `max_tokens` and `max_completion_tokens`, when the body has exactly one of them; without the `n` of one result; without `stream_options`. It changes the name of the output limit only for a refusal that names the parameter as unsupported or whose number was accepted before. Without a named cause only a probe tries them, one by one. The spelling of a certified answer is used for the model until the session ends. Every other parameter reaches the provider as the buyer sent it, or the provider's refusal reaches the buyer.

**Account state.** Only after the provider refused a probe with `401`, `402`, `403` or `429`, and only to name the reason, the adapter asks, with the same key and on the same host, the read-only requests `/user/balance` of the host and `/users/me/balance`, `/accounts`, `/user/info`, `/key` and `/credits` of the base URL. Once one has answered in its documented form, only this one is asked. Each such refusal asks. A question without an answer ends when a later probe of the same pair is refused, because the later question names the reason of that one. If the provider names the account or the key as unusable, or a remaining amount of zero or less, the reason of the refused probes of the credential is `account`. Everything else, also no answer, changes nothing. The question comes before no probe and stops no sale: a model that answers without money is sold. The amount is not kept and not shown.

A separate measured adapter is justified only for genuinely incompatible protocol/security behavior (e.g. distinct attestation/worker binding required by X6); qualification, code measurement and admission then follow the existing release process. The provider catalogue and legacy per-provider plugin documents are compatibility research/historical records, not a requirement to write a plugin for each provider.

**Ordinary endpoint trust.** Any actual public TLS-authenticated endpoint compatible with the measured protocol may sell, including customer-operated endpoints, without a provider-ownership whitelist. The receipt certifies actual observed endpoint response, reported model and usage parsed according to the measured adapter; it is not proof of correct weights, independent external inference, provider spend or economic independence. A seller-controlled server can report invented usage; the buyer chooses trusted endpoints under M C1. Existing native payment/Boosts rules govern actual paid work; do not claim independent token computation or absence of self-trading from TLS. For a known gateway that replays complete answers with old usage, the standard adapter may use only its existing request-body controls; a route requiring new header fields to disable or detect full-answer replay is not supported by that adapter. A genuinely distinct measured adapter may implement its own fixed protocol. Reject a known answer-cache hit under that protocol; no generic header extension. The ordinary certified record is trusted as the exact observed authenticated provider interaction for market accounting and applicable mining rules. Truth of the upstream provider's reported usage and execution beyond its endpoint is that provider's responsibility, not a proof supplied by Dexdo. Genuine reported cached input tokens retain their semantics. Unknown gateway semantics cannot certify a fresh protected execution. X6 requires actual evidence of every protected processing boundary. No provider whitelist disguised as a cache rule.

Plugins are compiled in and are not loaded at run time. The plugin code decides which tokens to certify, so it must be part of the measurement. A new plugin means a new release anyway, and loading at run time would add only a path for code substitution.

### 11.4 The core network client

For each profile, the core creates one `reqwest::Client`:
- rustls; the roots are only webpki-roots, with no system store and no additional roots;
- `https_only(true)`, `redirect(Policy::none())`, `no_proxy()`;
- TLS not below 1.2; the host name is checked by rustls in the standard way;
- no compression: the features `gzip`, `brotli`, `deflate`, `zstd` are not enabled, so the client decodes nothing; of the transfer codings it removes only `chunked`; an inference response with a `Content-Encoding` other than `identity` or a `Transfer-Encoding` other than `chunked` is a provider error (§10.6, step 7); no cookies;
- the end of a request without a complete answer is decided by the core (§10.6, step 11). The evidence check of an offer without an answer is made again beside the open one, after a pause of 1 s that doubles each time, until the grant ends. Each attempt is a complete check with its own challenge, connection, evidence, appraisal and chain time; the first that passes completely counts, and a failed appraisal refuses the offer at once;
- `tls_info(true)`: the core passes the connection's leaf certificate to the plugin in `Head::peer_certificate` [20];
- the headers `User-Agent: tee-miner/<version>` and `Accept-Encoding: identity`, so a provider that compresses by default sends the response unencoded.

The URL is the origin by the name from `Request::origin` plus `path`. In an origin of the form `https://*.suffix`, the asterisk takes the whole first label, and `suffix` has at least two labels. The host of such an origin is `subdomain` plus `.suffix`, where `subdomain` is one DNS label: `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`. This is how a plugin reaches an operator's resource that has its own host, for example `<resource>.cloud.example`. An ordinary origin has no `subdomain`. The core parses the resulting URL and checks the scheme, host and port against the origin. If the plugin violated the rule (no such origin, a path that does not start with `/`, another host, an invalid label), the request is not sent, and the response is `500 internal`. Standard inference uses only the exact current authenticated owner-granted canonical HTTPS base URL and its fixed read-only paths of the account state (§11.3), /models and /chat/completions paths. For this adapter require a public DNS name, no userinfo, query, fragment, wildcard or path escape; enforce public routable destination on each resolved connection (no loopback, private, link-local, metadata or internal addresses). No redirect, owner-selected proxy, custom root, request-supplied alternate URL or upstream target. Check current provider generation before private writes. Credentials are scoped to their original exact granted endpoint; a changed origin requires fresh user authorization and credential, not replay of the old key.

The core sends the method, path, headers and body unchanged and adds only `Host`, `Content-Length`, `User-Agent` and `Accept-Encoding`; if the plugin passed one of them itself, that is also a rule violation. Therefore the plugin can sign the whole request, as the HMAC signatures of cloud providers require.

### 11.5 Applying the interface to providers

The interface has been matched against the APIs of providers of all types described in the catalog: model developers, open-model platforms, aggregators, providers with a TEE and decentralized networks. Their interfaces and the conclusions for plugins are collected in the [provider catalog](TEE_Miner_Providers.md).

The shared OpenAI-compatible adapter is mandatory for compatible providers. Its endpoint comes from the authenticated owner grant and actual discovery. Only an actually different transport, usage semantics or protected-inference proof that cannot be handled by the measured shared implementation requires a new protocol adapter; new provider identity alone never does.

### 11.6 Credential scope

The inference credential is the user's own working API key obtained outside the market. For the standard adapter the signed encrypted plaintext is exactly {"base_url":"<canonical HTTPS endpoint>","api_key":"<nonempty user-issued key>"}, or api_key:null to revoke that exact grant. The signed target equals base_url; verify actual public DNS/TLS before any credential-bearing action and on restore. A different endpoint needs a new signed grant/key, never silent substitution. No management key, automatic provider account/subkey creation, funding or credit purchases. Use existing Session with key_origin=operator and actual provider key identifier if reported; never expose the secret. An implemented different protocol can exchange only the user's supplied credential as actually required.

The user knows their own working API key and may use it elsewhere; a key-scope/account spend report is not proof of exclusive miner spend or independent quota. The owner manages balance, quota, key rotation/revocation at the provider, outside the market. The miner stores the key only within its protected memory/sealed custody and never returns it.

**`prepare`** writes `model` = `provider_model` and `stream` from the query and authorizes the provider request with the working key. The request fields for `data_policy` and region are in the plugin canon.

**`spend`:** if the provider reports spend, the plugin returns the provider's report, or the part of it that the plugin canon names, byte for byte as `Spend::data`, with scope `Key` when the report covers only the working key and `Account` when it covers the account; otherwise `spend` returns `None`. Every whole occurrence of the working key in `Spend::data` is replaced by `[REDACTED]` (§11.2, rule 2). The fields of `Spend::data` are in the plugin canon.

## 12. Signed objects

### 12.1 Signature and envelope

The miner signs the 32-byte digest; the AVM Rust stream contract checks it in the same form:

```
sig = Ed25519(sign, SHA-256(prefix ‖ data))
```

| Object | Prefix | Data |
|---|---|---|
| Receipt | ASCII `tee-miner/v1/receipt` and the byte 0x00 | the payload bytes |
| Usage statement | ASCII `tee-miner/v1/purchase` and the byte 0x00 | the payload bytes |
| Request certificate | — | the preimage of §12.3, starting with `TMU5` |
| Market handover | ASCII `tee-market/v1/handover` and the byte 0x00 | stream address (64 bytes), `enc` (32 bytes), `ciphertext`, in that order (§10.11) |
| Market offer | ASCII `tee-market/v5/offer` and the byte 0x00 | the offer bytes of `TEE_Market.md` G10, built by the miner (§10.10) |

The receipt and the report are passed in the envelope `{"payload":"<base64 of the exact JSON bytes>","sig":"<hex64>"}`. Envelope verification:
1. decode `payload`;
2. verify the signature with the miner key from the registration or the evidence;
3. parse the JSON and make sure that the `signer` field matches this key.

### 12.2 Receipt

```json
{
  "v": 1, "type": "receipt", "signer": "<hex32>",
  "request_id": "<hex16>", "tool": "seller", "context": "<hex32>",
  "profile": "aggregator", "model": "gpt-oss-120b",
  "model_reported": "openai/gpt-oss-120b", "upstream_id": "…",
  "http_status": 200, "stream": true, "complete": true, "ended_by_seller": false, "certified": true,
  "input_tokens": 1200, "cached_tokens": 200, "write_short_tokens": 300, "write_long_tokens": 0, "output_tokens": 800,
  "usage": {"prompt_tokens": 1200, "prompt_tokens_details": {"cached_tokens": 200, "cache_write_tokens": 300}, "completion_tokens": 800, "cost": 0.00042},
  "provenance": null,
  "request_sha256": "<hex32>", "response_sha256": "<hex32>",
  "started_at": 1761700000000, "first_token_at": 1761700000412, "finished_at": 1761700004321,
  "certificate": {"preimage": "<hex, 113 bytes and 6 for each used line>", "sig": "<hex64>"}
}
```

| Field | Meaning |
|---|---|
| `signer` | the miner's `sign` key |
| `request_id` | the value of the `Miner-Request-Id` header, 16 bytes |
| `tool` | the seller program that made the request; `null` for a probe (§10.9) |
| `context`, `profile`, `model` | the parameters of `POST /v1/infer`; `model` is the canonical one |
| `model_reported`, `upstream_id` | from the `Outcome`; `null` if the provider did not report them |
| `http_status` | the provider's status; `null` if there was no response |
| `stream` | `Prepared::stream`; for `429 busy`, the query's `stream` value (§10.6) |
| `complete` | §10.6, step 10 |
| `ended_by_seller` | §10.6, step 11 |
| `certified` | the conditions for issuing a payable certificate are met (§10.6, step 13); the presence of a refusal certificate does not mean this |
| `input_tokens`, `cached_tokens`, `write_short_tokens`, `write_long_tokens`, `output_tokens` | from the `Outcome`, `null` if absent |
| `first_token_at` | the informational timestamp of the first token by the guest clock; `null` if there was none |
| `certificate` | `preimage` and `sig` under §12.3: status 1 or 6 when `certified = true`, status 3 for `429 busy` or 4 or 5 for other refusals; for a probe, §10.9; `null` while the request is running |
| `usage` | the provider's usage byte for byte, or `null` |
| `provenance` | from the `Outcome`: a reference to the provider's TEE evidence that the plugin verified, or `null` |
| `request_sha256` | the SHA-256 of the body in the form in which the seller program sent it |
| `response_sha256` | the SHA-256 of the bytes passed to the seller program; for `429 busy`, the SHA-256 of empty bytes |
| `started_at`, `finished_at` | informational Unix timestamps by the guest clock; the certificate intervals are measured separately with the guest kernel's monotonic clock; the seller program keeps the guest clock on the chain's time (`TEE_Market.md` P13) |

The complete encoded §12.1 ordinary receipt envelope (including JSON field names/syntax, base64 and signature: 23 + 128 + 4*ceil(payload_bytes/3) bytes for the compact two-field encoding) is bounded to 64 KiB, reusing the ordinary API size scale. Reserve that maximum per admitted ordinary request/probe before execution; for a busy refusal its exact known envelope size suffices. Charge retained encoded bytes and release unused reservation after publication. Bound receipt metadata during parsing before allocation: an oversized provider usage, upstream_id, reported model or provenance that prevents the complete receipt fitting is an unqualified parser outcome, never a payable certificate or a successful qualification. Return the existing bounded terminal failure receipt with offending metadata null, no truncated usage presented as exact, actual timestamps/hashes and prescribed status 4 or 5 (status 2 for an admitted failed probe). Preserve fitting usage byte for byte. Protected evidence packages under X6 keep their existing separate declared bounds and custody obligations. The hashes are computed without a salt. Receipts are not published on the chain. When publishing off chain, the seller program must take into account that the hash of a short request can be found by brute force.

### 12.3 Request certificate

The signed data (`preimage`) is 113 bytes and 6 for each used line:

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `"TMU5"` = `0x544D5535` |
| 4 | 32 | `miner_pubkey`, the `sign` key |
| 36 | 32 | `context`, the request id from the query of `POST /v1/infer`; zeros for a probe |
| 68 | 32 | `model_hash` = SHA-256 of the UTF-8 bytes of the canonical model |
| 100 | 4 | `first_token_ms`, u32 big-endian: from sending the request to the provider to the first token or the first part of another result; 0 if there was none |
| 104 | 4 | `generation_ms`, u32 big-endian: from sending the request to the last token or to the refusal |
| 108 | 1 | `status`: 1 — a response, 2 — a probe, 3 — `429 busy`, 4 — a refusal before the first token, 5 — a refusal after the first token, 6 — a response with a corrupted command (`malformed`, §11.2), paid as 1 |
| 109 | 2 | `code`, u16 big-endian: the HTTP status of the outcome (§8.2, §10.6). It is the provider's status when the provider answered, and otherwise the miner's own: `422` when the plugin rejects the body, `401` when the plugin or the provider rejects the seller's credentials (§10.6, step 5), `429` at status 3, `502` on a connection or TLS error, `504` when the peer no longer acknowledges. A request that the seller program ended before the first token gives `504`, also after the provider's headers; after the head of a `200` answer, streamed or not, every other refusal gives `502` except one of a body that the provider finished and the parser read to the end of the protocol (`terminated = true`, §11.2) without a provider error, before the stop on SIGTERM (§6), which keeps `200` (§10.6, step 13): so a provider error, a decoder error, a break, a body that the parser does not read to the end of the protocol or, after the first token, had not finished when the seller program ended the request, and the stop give `502`. |
| 111 | 2 | the number of used lines, u16 big-endian; 0 at statuses 3–5 |
| 113 | 6 each | the number of the line in the deal's `rates`, u16 big-endian, strictly increasing, and its count, u32 big-endian, above 0 (M G3) |

A probe counts by the list of the selected pair. Signature: `sig = Ed25519(sign, SHA-256(preimage))`. Statuses 1 and 6 certify payable usage. The buyer receives a TMU5 for statuses 3–5 with the error (§10.6). Apply §13. The speed is `1000 * output / generation_ms` tokens per second with the count of its result lines of tokens. Skip zero generation time.

**What a payable certificate asserts (`status = 1` or `6`).** The miner with this key, started from a measured release, performed a request with this `context` to the provider of the profile over TLS; the provider itself finished the response with HTTP 200, named a model from the `reported` of this canonical model, if this operation names one, and reported the counts, or the request states them where the deal's text says so; the intervals are measured with the guest kernel's monotonic clock (§10.6). The certificate confirms this completed response and the model and tokens named by the provider. It does not confirm delivery to the buyer: a payable certificate is issued also for a response read to the end after the buyer disconnected (§10.6, step 9). The buyer's confirmation of the model and the other terms is the deal concluded in the book; the debit is made under its terms and the chain state (§13). A response broken off by the provider, or ended by the seller program before it was complete, gets a refusal certificate without payment. The provider is responsible for the execution of exactly this model; a plugin that verifies its TEE evidence adds the proof to the receipt's `provenance`.

A `context` is one request `n` of one deal, and it is paid at most once, within the terms of its deal (§13); a buyer switch is a new deal with its own contexts, and each seller with a certified result is paid. The market excludes a repeated debit and mining accrual for this request; the eviction of a receipt from the miner's memory does not reset the accounting in the stream contract. No unbounded storage is introduced in the miner for this. Certificates of statuses 3–5 assert only the fact and the moment of the refusal at this miner.

### 12.4 Usage statement

This is a signed report for the owner, based on the provider's response. Payment by the buyer and mining are based on request certificates, not on this statement.

```json
{"v":1,"type":"purchase","signer":"<hex32>","profile":"aggregator","key_origin":"miner","key_id":"<hash>","scope":"key","observed_at":1761700000000,"data":{…}}
```

- `data` is `Spend::data` byte for byte: the provider's report with every whole occurrence of a secret of the session replaced by `[REDACTED]` (§11.2, rule 2). Its fields are stated in the plugin canon (§11.3).
- `scope = key` is the spend of the working key, `scope = account` is the spend of the whole account.
- The spend over an interval is the difference of two statements with the same `profile`, `key_id` and `scope`.
- The spend belongs only to the miner if `key_origin = miner` and `scope = key`. With `key_origin = operator`, the key is known to the operator. With `scope = account`, the spend includes everything the account has spent. In both cases the spend may include calls that bypassed the miner.
- The provider reports spend, not payments. Whether the credits were paid for with money or received as a promotion, the report does not show.

## 13. On-chain use

The miner does not reach the chain (§1). The market that uses its certificates is specified in the [market canon](TEE_Market.md), whose rule ids are given in brackets. This section states only what the miner's objects mean there.

1. **Check.** The stream checks G4 once per seller list or the TMU5 signature once per buyer refusal with the deal key (M S2, S4).
2. **`context`.** G1 derives `context` from the stream and `n`. The invoice signs both. The buyer signs the stream for admission (G2). The seller checks admission (P10). Receipt eviction cannot reset settlement.
3. **Payment.** Only statuses 1 and 6 earn payment. The Stream checks the used lines and prices each row by G3 within its own reserve (S3).
4. **Who sends what.** The seller sends ordinary results by #13 (P12). Only the buyer may also submit a TMU5 refusal with status 3, 4 or 5 by #14 (C5). Status 2 stays with the miner (§10.9).
5. **Disconnection and switch.** An ordinary buyer disconnection keeps draining (§10.6, step 9). A switch by the buyer counts as a disconnection (overview §8.1, item 5): the seller queues even a disconnected answer. A dropped connection does not guarantee that a provider stops spending; such spending alone gives no right to an extra payment by the buyer.
6. **Registration term.** V6 of TEE_Market.md controls the registration expiry: the minimum of the configured registration term, collateral expiry and applicable release retirement cutoff. The default term is a day. Renew halfway through the term (M P5). A valid registration of the certificate key is mandatory for payment; an expired or replaced one gives no grace period.
7. **Chain state.** The seller program and the buyer client read the contracts' events from a Block Manager of the network and take its rows as the chain's events; they trust the AVM SDK and the checks that the SDK itself makes and check nothing of the chain on their own (`TEE_Market.md` introduction, section 3.1).

## 14. Operator procedure

1. Deploy the canonical CVM release through its admitted launcher. Restrict the operator API's port to the intended clients, and allow the public port of `config.address` for buyers. The release does not offer a plaintext operator API.
2. `GET /v1/status`: make sure that the miner is running and take the `bootstrap_nonce`. The response is not attested.
3. Send POST /v1/attest with a fresh random nonce over HTTPS at the expected IP; retry while it answers 503 not_ready (§9.3). Verify evidence under §7.3, manifest v2 and its tls_spki_sha256 against the leaf SPKI of that same connection. For first binding require operator = null. For restore require the expected miner sign and exact original owner binding before reconciling last_seq. Do not treat a restored bound instance as a fresh one. A different owner is not accepted; explicit owner-directed disk erasure and fresh initialization are separate. The certificate does not replace the hardware check.
4. `PUT /v1/operator` with a signed binding (§9.2): the network, the owner contract, the own key, the expected key of the instance, the `bootstrap_nonce`. Check both signatures in the response and that the fields match.
5. The user obtains their own credential for any compatible endpoint. Send existing POST /v1/secrets kind=provider_credential with target=canonical base_url and signed encrypted {base_url,api_key}, to the verified kem/sign. Core checks exact TLS endpoint and discovers models. No market-managed provider account, admin key, provider whitelist or on-chain update.
6. POST /v1/secrets with tool_data for the seller program; for the market seller program, seller/wallet and seller/config (§15). Choose actual endpoint URLs and discovered API model IDs, set prices and requested concurrent sale slots using existing per-pair deals field (M P2). No separate operator API. On SNP and TDX supply original collateral or a valid cache key as in M P2/V5; prepare collateral only for reuse or when the native input limits require it.
7. Wait until the seller program registers its keys: they will appear in `key_manifest.tools` of the `GET /v1/status` response.
8. The seller program registers the miner in the seller wallet through the verifier contract of the platform, and renews the registration before it expires (`TEE_Market.md` 4.2, P4, P5); the seller wallet pays the fees. Check the result in the wallet's `tee.registration` event. Without a valid registration, invoices are not paid (§13).

After a restart, the operator attests the miner again (step 3). If the verified `sign` is the one it bound, the sealed state was restored (§6.1): the operator compares `last_seq` of `GET /v1/status` with the last `seq` it sent and, when it is lower, sends its secrets again from the next `seq`. Otherwise it repeats the procedure in full. An upgrade hands the state to the new release (§6.2).

The operator client is any program that follows this description; the repository has one in `tests/hardware/operator`. HPKE and Ed25519 come from standard libraries, the attestation check from `dstack-verifier`.

## 15. The market seller program

**Selected verifier policy opening (M K4).** The events name the selected code by its hash and do not carry the executable (M §3.1). The measured seller or deployment module reads the exact executable from the block that published it (M K4). When no Block Manager gives it, it takes the exact public executable from the already-approved release artifact/reproducible build, available to it before owner binding, including on a clean handoff target. This is the existing public release artifact, not a new policy service or authority. After owner binding and seller tool registration only, the operator can resend those same public bytes using existing signed encrypted `tool_data` target `seller/policy`, plaintext {"code_hash":"<hex32>","wasm":"<base64 exact selected WASM>"}. The same tool-data GET exposes them only to the measured seller. This public material is retained in memory, not added to the 1 MiB sealed secret state; resend if required after restart. The deployment module uses native/public artifact retrieval, not a tool_data input. Limit decoded WASM to the selected runtime's actual max_code_size (3,145,440 bytes at SDK 0.6.8 composition baseline); bound complete outer HPKE/JSON/base64 request before allocation by the exact maximum encoded size for one such object. No chunks/new endpoint, custom trust root, arbitrary policy URL or provider credential use. Verify actual successful native selection and BLAKE3(wasm) before opening M K4's unique canonical tee.policy.v1 record in ordinary admitted WASM static data (not a custom section). Retain only current and actually required previous policy openings during grace, and discard raw WASM after validation where exact opening can be reobtained. If matching public/native bytes are unavailable or invalid, withhold the affected operation, including the initial appraisal before binding. No requirement that a contract read Code Library.

The market seller program is the seller program of this repository that sells on the spot market (overview §13).

| What the seller program needs | Miner method |
|---|---|
| the seller's wallet key: the key of the network's standard wallet in that wallet's own standard format; the market defines no key format of its own (`TEE_Market.md` P1) | `GET /v1/tool/data/wallet` |
| config: selected (model, provider endpoint), prices and existing deals field = requested sale slots; address and raw collateral/optional on-chain cache key (M P2) | GET /v1/tool/data/config |
| `wallet_ed25519`, the public key of the seller's wallet key, in the manifest | `PUT /v1/tool/keys/wallet_ed25519` |
| the seller program's TLS key, created at its first start and kept in its own state (§10.12) | `PUT /v1/tool/keys/tls_spki_sha256` |
| inference for a buyer's request, through the profile whose exact provider endpoint the terms name (`TEE_Market.md` P11) | `POST /v1/infer?profile=<profile>&model=<canonical model>&context=<the request's context>&stream=…&cache_long_s=<the deal's long cache time>` |
| invoice | Read ordinary receipts (§10.7), capture under M P12, then delete. `POST /v1/invoice` signs their rows (§10.8). Only certified answers can earn money. |
| the encrypted endpoint and miner signature for each deal (`TEE_Market.md` P16) | `POST /v1/handover` (§10.11) → `enc`, `ciphertext`, `miner_sig` with `handover` |
| the miner's signature of each offer (`TEE_Market.md` G10) | `POST /v1/offer` (§10.10) → `signed_at` and `offer_sig` with `sell` |
| probe before `sell` | `profiles.*.probe` from `GET /v1/status` (§10.9); an offer is published only within the model's still-valid actually qualified capacity under §10.9; a pending or failed higher trial confers no extra capacity, and an invalidated earlier qualification cannot be used |
| the releases GOSH admitted and the latest passed critical change, for the key mark, the attestation and a handoff (`TEE_Market.md` P17) | `PUT /v1/tool/admitted` (§10.13) |

After a restart with the acknowledged sealed state restored (§6.1), the seller program recovers its `tool_data`, its keys and its own protected originals (§10.12), rebuilds its registration and its open deals from authenticated chain inputs and resumes eligible offers and deals only under M P3/P8/P10/P18. Restore M P12 queues, original deadlines and signed calls before admission. On 413 too_large or failed write retain the original in-memory receipt, withhold the native send and stop new admissions (503 not_ready) until persistence succeeds; retry the write as state shrinks. Restart recovery is guaranteed only for an acknowledged protected-state write under §6.1, subject to its authentic-old-state boundary: a finished RAM-only receipt before that write can be lost. Never infer non-execution from a missing certificate or missing reply; after restart hold unresolved funds until authenticated reconciliation. Without a restored sealed state the miner has a fresh key, the operator supplies `wallet` and `config` again, and old-key deals are not admitted. Definitively no-certificate work receives no payment; unresolved originals retain financial exposure under M P10/P18/P19.

## 16. Security requirements for the implementation

1. Secrets (the user's provider API key and any qualified session secret, `tool_data`, `sign`, `kem`) are kept only in memory, in `Zeroizing`, and in the sealed state of §6.1, and are not logged. No method returns them; the exception is `tool_data`, which only its own seller program receives. A key that the provider echoes in a response body, its `Content-Type` or a spend report reaches no method either: the plugin replaces it with `[REDACTED]` (§11.2, rule 2). A program that calls the pinned AVM SDK with a key writes the key, for each call, to a temporary file on a memory-only filesystem inside the same TEE, never on a disk, readable only by the SDK process (mode `0600`, owned by the user it runs as), and removes the file right after the call. It refuses the call when the file is not on a memory-only filesystem. If the program abandons a call while the SDK process still runs, it kills that process before it removes the file.
2. Logs are written to stdout and contain no request or response bodies, no authorization headers and no plaintext of secrets. The logs have only `request_id`, statuses and error codes, sizes and durations, and of the calls that the seller program makes on the chain the public account, method, nonce, status and amount and the network node's error text (M P7, P19); `public_logs: false`.
3. Environment variables are not read. The proxy is ignored (`no_proxy`), redirects are not followed, except by the AVM SDK, which follows to the block producer (`TEE_Market.md` introduction).
4. A plugin goes only to the origins of its profile; the core checks the host of the resulting URL (§11.4).
5. The operator's signature is verified with `verify_strict`; the operator key is checked as an Ed25519 point (`400 malformed` otherwise).
6. JSON is parsed by serde_json with size limits (§17) and the standard nesting depth limit: at most 127 levels (serde_json's recursion limit 128).
7. The attestation source (dstack or `/dev/sev-guest`) is called only for `attest` with `report_data` under §7.1 and, on SNP, for the sealing key and the miner's own report (§6.1).
8. The host can change the guest's calendar time. The core uses it only in timestamps and when checking the validity period of TLS certificates; the plugins also use it for token lifetimes, request signatures and the validity period of the provider's evidence. By shifting the clock, the host can cause an expired certificate or evidence to be accepted, but cannot forge them. The intervals are measured with the guest kernel's monotonic clock (§10.6, owner's decision of 2026-11-09); key destruction uses its received mark (§6.1); the handoff gate (§6.2, §10.13) checks the authenticated P13 current decision and already known cutoffs, with a conservative elapsed monotonic deadline from that decision; it cannot extend authority on a stalled or regressing view. Without SecureTSC the host can influence that clock as well; the seller program sets the guest clock forward to the chain's time (`TEE_Market.md` P13), so the host can make it run fast but cannot hold it behind the chain.
9. The release build contains no test TLS roots and no mock providers: the test plugin and the test root are linked in only in `cargo test`.
10. A panic in a handler gives `500 internal` and does not stop the process: it is caught by `CatchPanicLayer` from tower-http, and the build keeps `panic = "unwind"`.

## 17. Limits

| Parameter | Value |
|---|---|
| The request body to the operator API | 64 KiB; complete encoded POST /v1/secrets kind=handoff envelope, seller/config only when supplying the mandatory raw local handoff appraisal opening of §10.13, and POST /v1/import/start and /finish (§6.2), 2 MiB each, checked before allocation; ordinary config remains 64 KiB, validate the decrypted evidence-bearing purpose and the unchanged sealed-state bound before acceptance; existing tool_data seller/policy public WASM opening only, bounded by the actual selected native max_code_size plus exact encoding overhead (§15) |
| The sealed state (§6.1) | 1 MiB |
| The request body of the buyer endpoint (`TEE_Market.md` P9) | 4 MiB |
| Concurrent requests to the provider | Shared C_local qualified for the actual CVM, at most 256 per available vCPU, and the actual qualified upstream pool limit; all local work/probes share bounded resources. Beyond ordinary admission apply §10.6 step 2 (receipt-free 503 for exhausted terminal retention, certified 429 for exhausted execution slots with terminal room); only §10.9's bounded non-billable probes may test a higher upstream limit within the local safety bound. |
| The whole request to the provider, together with the parser's requests | no time of its own (§10.6, step 11) |
| Parsing of a non-streaming response by the parser | 16 MiB; a larger one is passed to the seller program but not certified |
| A plugin request through `Origins` | response body up to 4 MiB; no time of its own |
| A connection whose peer is gone | A reported close, reset, refusal or TLS error breaks it immediately. While waiting for an answer, look after 1 s, then 2 s, 3 s and so on without end. A TCP acknowledgment of data or a keep-alive since the previous look clears suspicion. Otherwise try a fresh connection to the same peer. If it opens, suspect `connection_lost`. If it fails and another address already used by the program answers (the Block Manager for the seller and module), suspect `provider_unreachable`, `sandbox_unreachable` or `hoster_unreachable` according to the peer. For an outbound connection of the module, the parent applies this rule using the most recent successful outbound dial to a different IP as the independent address, logs `destination_unreachable` for an unreachable destination and closes the relay on a break. Only the same suspicion at the next look breaks the connection. If neither answers, report `own_network_down` and keep waiting. Without an independent address, keep trying the same peer at the growing pauses. Two successive fresh connections that open without an acknowledgment on the old one show `connection_lost`. If neither path answers, the cause is unknown and the request stays open. Record the cause in the existing reason and log. Probes follow the pauses. These connection checks never break a request on silence alone. |
| The delivery buffer per request (§10.6, step 8) | 4 MiB; an overflow is treated as a drop by the seller program |
| Keep-alive to the seller program before the first token, and after it in a silence (§10.6, step 8) | every 10 s |
| The channel probe (§10.9) | The first output limit is the task's, in the adapter's native field (§10.9). A recovery probe may be one request; a capacity qualification group may run concurrently under §10.9, within actual unpromised local resources and known upstream limits. Not billable or mining work. |
| Imports pending on the new instance (§6.2) | Only the latest import begun is kept. Each new start invalidates the previous nonce. |
| Operator API (miner and deployment module): open connections | at most a quarter of the descriptors left when the listener starts. One request per connection. At a full table the connection without a running request from which no byte has come for the longest is closed for the new one; if a request runs on every connection, the new one is closed. No connection is closed for its age, and the handler's processing time is not bounded. Seller-program sockets, which carry `/v1/infer`, have no such bound |
| The seller program's buyer endpoint | no time limits; `TEE_Market.md` P9 |
| Retry after a failed `accept`, for example descriptor exhaustion | 1 s, then 2 s, 3 s and so on; the server keeps running. The buyer endpoint follows `TEE_Market.md` P9 instead and waits 1 s only while it has no open connection |
| The evidence of a confidential provider | 2 MiB; larger evidence is refused |
| The deployment configuration of Tinfoil | 1 MiB, the limit of Tinfoil itself; a larger one is refused |
| The network settings that a machine reads at its start | 65,536 bytes; with larger settings the machine does not start |

## 18. Tests and acceptance

1. **Vectors.** Test vectors are fixed for `report_data`, the digest of the secret's signature, HPKE (the reference is another implementation of RFC 9180), the digests of the receipt and the report, and the preimage and signature of the certificate on a fixed key.
2. **AVM.** A signed list or buyer TMU5 refusal passes the stream contract's check (section 13), tested with the AVM SDK. A changed byte, a foreign key, a foreign `model_hash`, `status = 2` in a payment, used lines out of order, twice or with the count 0, and a line of another length than the request's give a refusal; `status = 6` is paid; the payment amount is computed by the used lines, also at the last unit of an `up_to` and one above it, for a request with a result and for one with only an input in the unit of the method.
3. **The core with a test plugin** (only in `cargo test`).
   - A certificate is issued at status 200, with a body finished by the provider, `terminated`, and usage and a model from `reported`; its preimage matches an independent vector.
   - A certificate is also issued when the seller program drops: the request to the provider is read to the end, `complete = false`, the result counts full usage; a slow seller program does not slow down the reading of the provider.
   - There is no payable certificate without an end flag in the provider's protocol (`[DONE]` for `OpenAiChatCompletions`), on `error`, another model, a token count of 2^32 or more, a status other than 200, a decoder error and when the seller program ends the request: before the headers `504` with a certificate of `status = 4` in the body, after them a terminal stream error with `ended_by_seller = true`. A provider that is silent before the first token, between tokens or before a whole answer, and then finishes, gives a certified answer. A `prepare` error gives `422` with a certificate of `status = 4` in the body.
   - A probe group after actual selected config and live P8 claim, including first/recovery groups: one certificate per admitted member request, `status = 2`, `tool = null`, one existing per-model group status; a failed group does not break unrelated profiles. A failure certificate or the provider's `429` triggers recovery of that model (selected pairs with demand and live claims at `401`) as specified in §10.9; the miner's own 429 or receipt-free 503 starts none. Status retries never duplicate an active group. Apply the concurrent group regressions in verification/tee-miner/Acceptance.md.
   - A response with `tool_calls` whose `function.arguments` does not parse as a JSON object gives `certified = true` and `status = 6`; a response with a parsable command gives `status = 1`.
   - The responses `429` and `422`; `429` comes at once, without waiting, with a certificate of `status = 3`.
   - Refusals give statuses 4 and 5 with zero tokens; the refusal certificate comes in the body of `504` (`error.metadata.certificate`) and in `error.metadata.certificate` of the terminal error, and the busy certificate in the body of `429` (`error.metadata.certificate`).
   - The owner binding is set once: an exact repeat gives `200`, a different one `409`, an invalid signature `401`, a foreign nonce `400`.
   - Secrets: an invalid signature gives `401`, a repeated `seq` `409`, a ciphertext to a foreign `kem` `400`. An `activate` error does not advance `seq`.
   - Replacement of the session; a receipt is kept until its seller program deletes it, and each read until then, also after an answer that the seller program lost or read only in part, gives the same envelope; another seller program cannot delete it; each probe member receipt is kept until the next group of the same (provider, model) ends or the pair is removed under §10.7, and its tool `DELETE` gives `404`.
   - A receipt of another seller program gives `404`.
   - In the UKI, a seller-program process under its own uid cannot connect to another tool's socket: the OS refuses the connection before any API request. A `404` from a separate API does not replace this isolation check. `deploy/uki/test_qemu_guest.py` boots the release init and miner under QEMU and records `EACCES` for the other tool's socket (section 6).
   - A plugin with an inadmissible origin, an invalid `subdomain` label or its own `Host` header gets `500`, and the request does not go out.
   - A response with a `Content-Encoding` other than `identity` or a `Transfer-Encoding` other than `chunked` gives `502 provider_error` with a certificate of `status = 4`, and none of its bytes reach the seller program; `identity` is forwarded.
   - Descriptor exhaustion makes `accept` fail without stopping the operator API, which serves again once descriptors are free. A slow handshake, request head, request body or reader is served to the end while the table of section 17 has room, and a complete request whose handler answers late is answered in full. At a full table the connection without a running request from which no byte has come for the longest is closed for the new one; if a request runs on every connection, the new one is closed, and the server closes its descriptor. A peer that pipelines requests gets one answer. In the UKI, a seller program's bind of the operator API's port fails with `EADDRINUSE`, because the miner holds the port before any tool starts (section 6).
   - After the end of the body, the parser makes a request through `Origins` and checks `Head::peer_certificate`. The seller program receives the body without waiting for this request; the receipt appears after it, and until then `GET /v1/receipts` waits. A parser that finishes late gives a certified answer; one that the seller program ends gives none.
4. **Release plugins.** For each exercised compatible endpoint and the shared adapter, recorded provider responses (JSON and SSE) give the expected `Outcome`. A recorded response that echoes the session's secret in its body, also split between two fragments, and in its `Content-Type`, and a spend report that echoes it, reach the seller program, `raw` and the purchase report with every whole occurrence replaced by `[REDACTED]`; for a body without a whole secret, two secrets of one length give the same fragment ends (§11.2, rule 2). A live run with the plugin's credential: user-issued API key, a streaming and a non-streaming request, the `reported` values for each model of the profile, `cached_tokens`, and, only for a test profile or genuinely distinct measured adapter defining `data_policy = no_retention`, check the adapter's no-retention request fields. For ordinary owner-granted endpoints verify null metadata and no profile overrides; do not infer retention guarantees. Where authenticated spend and per-response cost are actually available, report their true key/account scope. Approximate equality with receipt costs is a valid test only when the test controls exclusive key usage over the same interval; do not require a report from unsupported providers or assert exclusive spend of a shared user-issued key. Provider qualification uses documented real responses, exact authenticated owner grant, capability/usage checks and concurrent probes of the actual credential/known shared quota (§4). Do not use the test stand's catalogue as a production list.
5. **Hardware.** The current provider CVM qualification is SNP: on a real SEV-SNP VM of the provider with a UKI release, the evidence passes the checks of §7.3, and `MEASUREMENT` equals the one computed in advance from the published firmware, the UKI and the launch parameters; a UKI with one changed byte gives another measurement and the refusal `measurement_rejected`; a report with `POLICY.DEBUG = 1` is refused. The retained TDX design requires a real dstack CVM, `dstack-verifier` and §7.3 checks, and exact release `compose_hash` when TDX qualification resumes. Nitro module qualification follows §22.
6. **Release.** Two independent builds give identical UKI bytes and measurement for the current SNP release. Nitro EIF reproducibility follows §22. The retained dstack design checks identical image digests and `compose_hash` when qualified. The rules of §3.3 are checked automatically against `docker_compose_file`, the rules of §3.5 against the initrd contents and the command line.
7. **Universality.** On the identical measured production binary add the selected list of real distinct compatible endpoints, including direct xAI/Grok and the other owner-authorized endpoints, and a previously unseen API model using independently user-issued keys; create their canonical Books and publish signed v3 readable endpoints without any provider/model/Book whitelist or Parameters write. Test streaming/nonstreaming, TLS host/path and key mismatch, invalid certificate, DNS rebinding to nonpublic address, redirect, canonical URL variants, modified URL or digest, actual model substitution, local grant revoke/rotation/restart, and buyer filters. No provider label, registry or admission version. A genuinely different security/protocol adapter may require a new measured release; ordinary endpoint additions do not.
8. **Load and local-resource qualification.** Reuse `bench/run.sh` and `bench/seller_run.sh`; the latter exercises the complete buyer TLS -> measured seller -> miner -> provider -> response, receipt and settlement path. External load generator and provider imitation must not consume the tested CVM's resources. Test-only roots/endpoints never authorize production work. Record exact release/build, platform, actual CVM vCPU/quota, RAM and network/FD limits, configuration, observed workload and the corresponding qualified aggregate receipt/pending-effect entry/byte, buffer and connection/FD budgets applied by §10.6; historical local dummy results in `bench/README.md` are diagnostic only. On each selected real SNP CVM configuration in the current qualification exercise simultaneous providers/models/Books sharing the same guest, with ordinary chain/event processing, signing, receipts and settlement enabled. Measure CPU of the entire CVM (including kernel and co-resident tools), memory and buffer/receipt backlog, sockets/descriptors, ingress/egress throughput and p50/p95/p99 TTFT/end/stream lag, completed requests/s and SSE events/s; use a load source with capacity above the target. Step the total concurrent load up to the sustainable bound (never assume 256/vCPU passes). At the accepted C_local require at least the existing 100 SSE events/s per stream long-response test and a rapid short-request test; exercise large legal requests and nonstreaming responses, slow/disconnected buyers, new TLS connections and delayed settlement/chain events. Require zero overload errors/429 under the supported tested workload at the admitted limit, no unbounded queue/memory growth, no loss/duplication of certified work, no sustained stream lag or starvation and whole-guest CPU <=70% with safe headroom in other resources. Under deliberately excessive or resource-degraded load the miner must limit admission (receipt-free 503 if terminal retention cannot be reserved, certified busy 429 if execution slots are exhausted with retained terminal room), preserve unrelated existing work and settlement, and recover without OOM or deadlock; do not require successful completion of deliberately stalled clients. Use actual measured per-CVM limit or lower; document actual workload and measured bounds, not a universal throughput guarantee. Exercise the actual production qualification path and acceptance regressions on the measured configuration; no increase of ordinary admission before demonstrated qualification. Test full entry/byte budgets with one byte of headroom and concurrent completions, and actual idle sockets, not only running slots. Test multiple providers each independently able to exceed C_local; aggregate advertised/pending/live P8 slots must never double count the physical capacity. Test actual reduced guest resources, shared quota failure and restart. No new hardware platform or separate production buyer implementation is required.
9. **Integration with the market (§13).** The rules of `TEE_Market.md` are tested on the contracts, the seller program and the buyer client, apart from the miner core tests. One session is one deal with one seller and one provider; the deal holds money ahead of its requests, topped up through the book in the background, and each request has its own number, chosen by the buyer client, and its own `context`, and the request signature authenticates the buyer. No request waits for a chain write or read, except the order and the endpoint handover of a new deal at a session's first call or at a move, and the seller program's reads of a deal it does not know yet; the seller program admits a request from its own state only while the deal's free money covers its reserve, and otherwise answers `402 not_covered`. A request is settled at most once and never more than the deal's worst-case reserve; a repeated invoice or refusal changes nothing; money left after a request stays in the deal until it ends. A receipt read that ends without a complete answer is read again at the next read of the event view, and its request settles once by P12. An offer with invalid endpoint/signature, insufficient context, excluded buyer endpoint or unusable/expired capacity is ignored. Test both submission orders of a buyer refusal and a seller list. Count the number once. Errors reach the application unchanged and keep the deal open, except the move errors of C4 (`429` or a failure of C1 before the first token: a 5xx error, a setup error, no connection or a connection that breaks), which move the session at once to a new deal from another offer and close the old deal in the background. On a move, the seller queues certified answers and refusals under P12. The buyer closes a deal at any time; after the first `close` no new request is admitted, running answers of any length end and are paid, and the seller's last bill returns the rest at once. Without a message of the seller for more than 1,200 s a `close` from anyone ends the deal; while one answer runs longer, empty bills keep it open. A deal in which no answer runs gets no empty bill; after the same 1,200 s the seller program ends it with `close`, and the buyer's next request orders a new deal. An ordinary buyer disconnection keeps draining. Renewal overlaps the previous term; an expired or replaced registration allows no payment. Offer choice follows C1: each offer's rank by its own uptime over the last `RANK_WINDOW`, the pause of a failing offer, zero-price precedence; otherwise draw one candidate weighted by 1/price², then highest rank at its price, sorting by price, speed or latency on request; the session mapping follows C7. The seller program withdraws and returns its offers as the slots fill and free (P8). One seller wallet offers the same canonical model from two providers in one book, with different configured price triples and the same context length. Give both offers successful request history in the same `RANK_WINDOW`. Cause a failure before the first token on a deal from one offer. Once the failure is counted, check that its rank falls below the other offer's rank and that the other offer's rank stays unchanged. Check that the move excludes only the failing (seller wallet, provider id) and can order a replacement deal from the other provider of the same seller wallet (C1, C4). Each offer carries its pair's prices, and a deal ordered from each offer carries the respective prices. A pair absent from actual owner grant, API discovery/qualification or configured prices has no offer. Changing one pair's prices updates only that pair's offer; removing its prices withdraws only that pair's offer. Open deals keep their original prices. With spare miner and profile concurrency and `deals = 1` for each of the two pairs, submit two valid, covered orders for one pair before the seller reads another event view and confirm that only one can deploy a stream. An order for the other pair can deploy only if a distinct global and provider reservation exists; with total capacity one, simultaneous offers in different Books cannot authorize two orders. The first pair can fund a replacement only after its original reservation is released (`TEE_Market.md` P8). Repeat the cap check across offer depletion and renewal. Repeat the offer identity check with equal configured prices and context length: storing or renewing either offer preserves the other. Withdrawal, expiry and depletion delete only the affected offer and identify its provider id. The buyer client orders the selected offer and rejects terms with a different provider id. After a restart the seller program uses the profile named by each deal's terms, regardless of its current offers (`TEE_Market.md` B1–B7, P3, P8, P11 and C1–C2). Test an account limited to one concurrent request across 100 eligible pairs, multiple API keys with a known shared quota, quota exhaustion/credential expiry and restart with pending funded offers. Test a reduced native quote cannot increase authorized order count; no overcommit while withdrawal is unresolved. Test expired eligibility and missed offer-removal notice cannot accrue beyond the last proved readiness/offer interval (B §2).
10. **The deployment module (§22).** The answer of a registered module of an admitted version is accepted, and a miner with the `hw_identity` of its `DeployCert` registers; another chip gives a registration refusal, and the answer of an unregistered key is refused. A module takes no order from the order contract of another module operator. A module registration with an enclave document in debug mode, with a foreign root, an expired chain or another PCR0 is rejected. The VPSBG console plugin is checked on a real account: ordering, UKI upload, launch, attestation, the deploy certificate, `recheck`.
11. **Test builds (section 8.1).** The UKI and EIF builders enable no test feature in a release and refuse release binaries that hold test inputs or test keys. The certificate and its checks are the same in test and release builds.
12. **Sealed state and handoff (§6.1, §6.2).** On SNP hardware, with the key request of §6.1, a restarted miner restores the same `sign`, `kem` and `tls`, the owner binding, the operator key and the seller program's state. A miner of a changed measurement and a slot from another machine keep new keys in memory only, write nothing and report `"sealed": false`; an erased disk starts fresh and seals; a torn write of one slot keeps the other; an older slot restores the older state with its `last_seq`. A handoff moves the state only between instances of admitted releases that verify each other; it is refused to an unadmitted release, to measurements whose hash differs from the admitted one, to a non-TEE peer, to an instance that already has an operator key, to an instance that does not seal, to a peer whose attested `sign` is not the secret's, and when A's attested `sign` differs from the one in the state; a handoff repeated after a crash ends with `done`; after it the old instance has erased both slots. A change that would bring the sealed state above 1 MiB, or slot 1 past the end of the disk, is refused with `413 too_large`. A received destruction critical_at greater than sign_mark starts fresh with new keys and seals the new mark; equal or lower policy marks return 200 without regressing any stored mark or installing a stale permission (§10.13); at a first start no key exists and every tool endpoint except `PUT /v1/tool/admitted` answers `503 not_ready` until the first body; a slot whose `launch_mit` or `platform_info` differs from the current report starts fresh; an import whose sign_mark predates the effective transfer mark or exceeds B's authenticated destruction mark is refused with 403 peer_rejected; an SNP report whose `LAUNCH_TCB` is below the floor is refused; an SNP report without a critically required bit in `LAUNCH_MIT_VECTOR` is refused; a slot sealed under a lower `tcb` than the current `COMMITTED_TCB` starts fresh; both handoff roles require a body of §10.13, currently admitted unretired peers and the current `transfer_critical_at` compatible with the release's `policy_critical_at`; acceptance exercises a lost finish acknowledgement with durable freeze, exact-peer reconciliation and no resume while uncertain, definitive pre-write refusal, restoration of the freeze on restart, ordinary power loss after erasing each slot, an installed view reaching its known next policy deadline without replacement, same-second distinct policy selections, both own/peer effective retirement during drain, and import of only sign/mark/binding/tool state while B retains fresh local KEM/TLS keys and starts secret sequence at zero; `POST /v1/attest` answers `503 not_ready` on both APIs until such a body has been applied.

13. **Owner binding and operation identity.** Tests cover independently encoded binding signatures, copied keys and altered
    fields, bootstrap/attestation nonce separation, first-binding races, exact
    retry and pre-binding guards; the immutable operation identity under
    concurrency and session replacement; and secret non-disclosure. The
    request certificate vectors (§12.3) are fixed, and incomplete
    delivery is certified (§10.6, steps 9 and 13). One image's bytes are
    independent of owner initialization (§3.1).

## 19. What the program does not have, and why

| Absent | Why it is not needed |
|---|---|
| A miner config | Production profiles/models from authenticated owner endpoint grants and actual TLS discovery (§4); operator key via PUT /v1/operator, prices/selection via seller/config. No production model list embedded in image. |
| The commands stop, drain, rotate, reattest and events | Stopping is a restart of the CVM, a new session is a new `provider_credential`, a repeated attestation is `POST /v1/attest`. The registration is tracked by the seller program and the contracts |
| Translation of provider formats | The seller program forms the request in the format of the profile's provider; the miner does not translate the format, and records the hashes of the passed bytes in the receipt |
| Loading plugins at run time | The plugin code decides what to certify and must be part of the measurement |
| A file system on disk | The disk holds only the sealed state as raw bytes (§6.1); on dstack it is ephemeral (§3.2) |
| Own cryptography, TLS and TDX verification | §2 |
| Quotas per seller program and model | The spend is limited by the user's authenticated actual provider limits under §4 and M P8 |
| WebSocket and gRPC to providers | All supported providers in the catalog have a streaming HTTP API; WebSocket and gRPC are additional transports for them |
| Batch and deferred requests (batch, deferred, background) | The receipt and the certification relate to the response to the seller program's request, while a deferred result comes with another request |
| Outbound provider TLS outside WebPKI: self-signed certificates and IP addresses | WebPKI authenticates the provider. Providers without it are not supported (catalog, section 9) |

## 20. On-chain verifier and the registration in the seller wallet

### 20.1 Backend

| | Intel TDX | AMD SEV-SNP |
|---|---|---|
| Proof | TDX quote | SNP attestation report |
| Rust library | [`Phala-Network/dcap-qvl`](https://github.com/Phala-Network/dcap-qvl) | [`virtee/sev`](https://github.com/virtee/sev), SNP and `crypto_nossl`, only the verifying subset without device I/O |
| Trust chain | Intel PCK/DCAP collateral | AMD ARK → ASK → VCEK or ARK → ASVK → VLEK |
| Verification | Signatures, TCB, revocation, collateral, measurements, REPORT_DATA | ECDSA P-384/SHA-384, the AMD chain, TCB, policy, measurements, REPORT_DATA |
| Contract type in the Acki Nacki runtime | evidence `tdx` | evidence `sev-snp` for dstack and the measured UKI |

`dcap-qvl` verifies only Intel SGX/TDX. In the Acki Nacki runtime each deployment uses one contract type, SNP, TDX or Nitro; evidence of another platform gives `unsupported_evidence`. The Rust core is shared.

The third backend, AWS Nitro Enclaves, verifies only the deployment module's enclave (section 22). Its evidence is the NSM attestation document: a COSE_Sign1 with ES384 over a CBOR payload, read by the core's own strict CBOR/COSE reader. The signature and the certificate chain from the AWS Nitro root through the document's `cabundle` to its leaf are verified with `p384`, `x509-cert` and `der`, the crates the SNP backend already uses. The policy pins the SHA-256 of the AWS root certificate DER and lists the admitted 48-byte PCR0 values. Nitro evidence carries no TCB level and no hardware identity. The backend has only the full `verify` entry point: `prepare-collateral` and `verify-cached` refuse `nitro` collateral with `unsupported_evidence`.

The contract input: the evidence (the platform attestation, either dstack with the event log or the SNP report of the measured UKI, and the key manifest), the certificates/CRL/TCB collateral, the approved policy and the chain time; the contract does not access the network. The collateral is delivered by any untrusted sender; the contract verifies its authenticity, validity period and revocation relative to the chain time. A revoked certificate in the chain gives `invalid_tdx_evidence` or `invalid_snp_evidence`. The Intel and AMD trust roots are fixed in the verifier contract's code; changing them requires an authorized same-package `CODE_UPGRADE` at the existing address (`TEE_Market.md` K4), taking effect at the effective time its publication names (section 20.2). `signature_valid=true` or a self-declared TCB level are not accepted.

### 20.2 Mandatory policy checks

- **TDX:** `ATTRIBUTES.DEBUG = 0`; a TD with debug or profiling enabled, a reserved attribute bit set, migration enabled, `SEPT_VE_DISABLE` clear, or any service TD (`SERVTD_EXT` or a nonzero `MR_SERVICE_TD`) is refused (`invalid_tdx_evidence`); MRSEAM and the TDX module version from an allow-list; `MR_SIGNER_SEAM` and `SEAMATTRIBUTES` must match Intel-signed module identity, including its attribute mask; XFAM; MRCONFIGID, MROWNER, MROWNERCONFIG by policy; an MRSEAM, module version, XFAM or one of the last three values that the policy does not name gives `policy_rejected`; the RTMRs are recomputed from the event log and give the release manifest.
- **SNP:** `POLICY.DEBUG = 0`; the migration agent is forbidden; the other `POLICY` bits (including SMT) equal the value recorded in the policy for this provider; VMPL by policy (`policy_rejected` when one of these fails); `SIGNING_KEY` (VCEK or VLEK) and the corresponding chain; `REPORTED_TCB` is checked component by component against the policy floor and minimum for that CPU product and stepping: a report whose `REPORTED_TCB` or `LAUNCH_TCB` is below the floor (`min_reported_tcb`) is refused (`policy_rejected`), and critical changes raise the floor. A mitigation bit that a critical change requires is required in `LAUNCH_MIT_VECTOR` as well as in `CURRENT_MIT_VECTOR`. A guest launched below a raised floor, or without a required bit, is therefore refused, and its relaunch starts fresh (§6.1). Known limits: whether `LAUNCH_TCB` reflects provisional firmware at launch, and whether `ALIAS_CHECK_COMPLETE` can become set while guests run, need AMD confirmation; the report cannot show either case. SMT is allowed; the complete provider-recorded `POLICY` equality check still applies. For each product the policy fixes the required bits of `CURRENT_MIT_VECTOR` and `LAUNCH_MIT_VECTOR` and the required `PLATFORM_INFO` ECC and alias-check state. A report is checked only against the rows of its processor. A report of version 3 or later matches only the rows of the product that its CPUID family and model name, which is also the product of its certificate, and none when they name no product. A row may name a CPU stepping (`stepping`) and then matches only a report of version 3 or later whose `CPUID_STEP` equals it; a row that names none matches every stepping of its product, so a report of version 2, which carries no CPUID, matches only such a row. Either every row of a product names a stepping or none does: beside the rows of a stepping, a row that names none would also admit that stepping, at its own floor. A report that matches no row is refused (`policy_rejected`). Apply every check to each approved product or stepping row using that product's TCB layout and AMD mitigation-bit definitions. Milan has no FMC and distinguishes B1 (`CPUID_STEP` 1) from B2 (Milan-X, `CPUID_STEP` 2), with separately published microcode levels. Missing required bits, or a report version unable to attest a required property, give `policy_rejected`. The admitted profiles must work at ordinary providers on ordinary hardware; these checks are mandatory admission conditions. Release: in dstack, MEASUREMENT together with HOST_DATA/ID block give the release manifest; on a provider CVM with a measured UKI, MEASUREMENT is in the release list computed in advance from the published provider firmware, the UKI bytes and the launch parameters (number and type of vCPUs, guest features); HOST_DATA and the ID block are zero there and are not used. The current release qualification scope is defined in the release policy below.
- **Nitro:** PCR0, PCR1 and PCR2 are present (`malformed_input` otherwise); a document in which any of them consists only of zero bytes is in debug mode and is refused (`policy_rejected`) before PCR0 admission; the full 48-byte PCR0 equals one of the policy's admitted values (`measurement_rejected` otherwise); PCR3, PCR4 and PCR8 are not checked; no AWS account or signer restriction is imposed. `user_data` is the key manifest hash, `nonce` equals the issued nonce and the envelope nonce, and `public_key` is the manifest's `kem` key (`invalid_binding` otherwise). `cabundle[0]` is the pinned root; every certificate, the root included, is within its validity at chain time (`expired_evidence` otherwise); every certificate below the root is signed by its issuer with ECDSA SHA-384 and a P-384 key, and the COSE signature verifies with the leaf's P-384 key; every certificate parses as DER and carries keyUsage, `keyCertSign` on the issuers and `digitalSignature` on the leaf; the issuers are CA certificates within their path length, the leaf is not a CA, and no certificate has an unknown critical extension (`invalid_nitro_evidence` otherwise). The document is an untagged COSE_Sign1 with the protected header exactly `{1: -35}`, an empty unprotected map, an attached payload and a 96-byte signature; its CBOR payload follows the AWS format with definite-length strings, no tags and no unknown or duplicate keys (`malformed_input` otherwise). The COSE_Sign1 is at most 16,384 bytes, checked before parsing, each certificate at most 1,024 bytes, and the chain at most 8 certificates, the leaf included (`input_too_large` otherwise). The complete rule list is frozen with the vectors in `tests/tee-verifier/fixtures/aws-nitro-2026-11-07/README.md`.
- **TCB status:** the admission matrix and its grace values are on chain in the verifier contract's code. `UpToDate` is admitted when all mandatory checks pass. For SNP, `UpToDate` means that every component of `REPORTED_TCB` meets or exceeds the policy minimum for that CPU product and stepping and all other mandatory checks pass; equality of CURRENT, REPORTED, COMMITTED and LAUNCH TCB vectors alone is insufficient. An SNP report at or above the floor but below the minimum is `OutOfDate` and is admitted only before the applicable grace deadline. A policy that names no SNP minimum for a CPU product and stepping admits no report of that product and stepping (`policy_rejected`). For Intel, signed TCB Info and QE Identity must each have `tcbEvaluationDataNumber` at least the standard evaluation current at policy publication. A TDX policy that names no `tcbEvaluationDataNumber` minimum admits no quote (`policy_rejected`). `SWHardeningNeeded`, `ConfigurationNeeded` and their combinations require a nonempty list of advisory IDs, with every ID explicitly listed in the policy; every constituent status condition must pass. For these hardening/configuration exceptions and their combinations, an empty advisory list is refused. Unknown statuses, verification errors and `Revoked` are refused. An unknown status and a status whose grace deadline has passed give `policy_rejected`. A `tcbEvaluationDataNumber` below the minimum, an empty advisory list and an unlisted advisory ID give `policy_rejected`; `Revoked` gives `invalid_tdx_evidence`.

A grace period is the time after the vendor marks a profile `OutOfDate` during which registration and renewal remain admitted. It is an admission deadline, not a cap on registrations already issued: each keeps its original expiry (market V6, V11). Noncritical advisories never require stopping a miner. A critical advisory permits reading guest memory or keys, forging attestation, or controlling the guest without physical access; it has no outdated-TCB grace. A critical change still takes effect only at the effective time its publication names (`TEE_Market.md` K4).

A policy change applies only to a whole hosting provider or platform profile, never to an individual machine: no individual revocation or policy-triggered stopping is permitted. GOSH announces each change with advance notice (`TEE_Market.md` K4). The machine watches its own grace: its seller program reads successful K4 selections and authenticates their policy openings, and passes the effective transfer cutoff and separate destruction mark to the miner (P17); the seller can relocate before the grace deadline. The deployment module watches the Nitro verifier's corresponding selections for its own key (section 22). This does not change section 22.2's failed-deployment mismatch shutdown. When a vendor bulletin or published research establishes compromise of a CPU line or profile, the GOSH multisig removes that profile through a policy code upgrade with notice. A critical change, such as a removed or compromised profile, a replaced vendor root or a critical advisory, makes the keys of the machines it covers leaked. Every miner of the platform therefore closes the deals of its old keys by the protocol (`TEE_Market.md` P17, S5), then starts fresh with new keys, and from then on never attests or hands over the old ones (§6.1, §6.2, §9.3); the seller reissues its credentials. A compromised vendor root is replaced by the same authorized code-upgrade path; no per-machine denial list is introduced.

#### Current release policy

**Qualification baseline (owner decisions 2026-12-11 and 2026-12-20).** Use the exact SNP/Nitro candidate with SHA-256 `f1b31f68d3332bf9606535c9d1f78564164f6f3a3c730d4f00222f812e7969e4`. It retains fixed provider policy A and the pinned AMD and AWS trust roots. K3 authorizes the exact measured releases and K4 authorizes the selected verifier policy. Qualify those exact artifacts with a fresh genuine report, signed collateral, actual chain time, the original K3 opening and authenticated placement evidence. Production deployment requires the separate final acceptance. Owner decision (design record 179, comment 7634019823).

The candidate covers Turin and Milan B1 with VCEK and VLEK for each. The recorded VPSBG Turin Classic C1 row-23 report matches the Turin floor and minimum `(3, 2, 6, 98, 1)` for both reported and launch TCB. It has report version 5, VMPL 0, guest policy `0x30000`, both mitigation vectors `0xfff` and `PLATFORM_INFO` `0x65`. The replay admits that recorded boot as `UpToDate` with its original K3 opening. The historical VPSBG Milan B1 report `(4, 0, 29, 222)` is admitted by the Milan B1 floor and minimum `(3, 0, 28, 222)`, which the owner set on 2026-12-20 (SNP 30 before). Use the existing Turin server for preparation and final qualification. Any other claimed supported profile needs its own fresh genuine passing report. Milan B2 and Genoa are outside this release's qualification. Historical approved policies and profiles retain their recorded scope. TDX qualification remains deferred. Release qualification matrix: `tests/hardware/RUNBOOK.md` §5.1.

**AMD release policy freeze (standing owner decision 2026-12-11).** Except for the Milan SNP floor and minimum, which the owner lowered from 30 to 28 on 2026-12-20, keep the accepted AMD bootloader, TEE, SNP, microcode and FMC floors and minima, report version, guest policy, mitigation masks and platform-info requirements unchanged through this release. All existing mandatory checks and the Turin rollout-gap acceptance remain operative. The security-audit memo is **deferred by owner 2026-12-11; baseline retained**. A later K4 policy release may reconsider those settings only after the actual provider ships the relevant firmware, a fresh genuine report proves the corresponding fields, and the owner explicitly approves the exact policy delta from an issue-specific audit. Security-audit memo (design record 179, comment 7629372012), owner decision (design record 179, comment 7634019823).

### 20.3 Result and registration

`VerifiedTee v1 { platform, hw_identity, release_id, miner_pubkey, key_manifest_hash, tool_keys, tcb_status, collateral_expires_at, attestation_hash }`. `release_id` is the `compose_hash` for dstack or the `SHA-256(UKI)` of the release to which the matched measurement belongs; `tool_keys` are the seller program keys from the manifest. For TDX, `hw_identity` contains the PPID and FMSPC from the PCK chain: the PPID identifies the device, the FMSPC is the platform family and does not replace the PPID. For SNP these are the `CHIP_ID` and the key type (VCEK/VLEK). The attestation is performed at registration and renewal, not at every request.

For `nitro`: `platform` is `nitro`; `hw_identity` is empty, encoded `{"kind":"nitro"}`; `release_id` is SHA-256 of the 48-byte PCR0, which the policy admits and the verifier compares in full; `miner_pubkey` is the module's `sign` key from its manifest; `tcb_status` is `NotApplicable`; `collateral_expires_at` is the earliest `notAfter` of all certificates in the document, the `cabundle` and the leaf. In AWS documents that is the leaf, about three hours after the document. The verifier contract checks it at `verify`; it does not limit a module registration, which has no lifetime (`TEE_Market.md` V8).

TeeRegistration v1 is defined by M V6/W3. At verifier execution expires_at is the minimum of block_time + registration_s, authenticated collateral expiry, and applicable release retirement cutoff. W3 stores the supplied expiry unchanged; delayed wallet receipt does not extend it. For collateral use the earliest authenticated validity endpoint of every required certificate, CRL, TCB Info/QE Identity and other mandatory signed platform data under V5; absent a valid required endpoint, verification fails. V4 caching is optional and never extends validity. Raw and cached V5 enforce the same fresh report, binding and applicable policy.

Registration of a miner requires provider evidence (`provider_evidence`, overview §6): the deployment module's certificate `DeployCert` (§22) in its answer to the order of the machine. The Nitro verifier contract accepts the answer only of a module registered with an admitted version, checks its signature and passes the `hw_identity` of its `DeployCert` to the seller wallet (`TEE_Market.md` V12, W6), which accepts the miner's report only if its `hw_identity` equals it. The seller wallet keeps the `hw_identity` proven this way, so a renewal or a miner restart on the same machine needs no new answer until a critical `nitro` change raises `nitro_epoch` (`TEE_Market.md` W3).

Alternatively, `provider_evidence` is `vlek` for an SNP report signed with VLEK (`SIGNING_KEY = 1`) and authenticated under ARK → ASVK → VLEK, whose VLEK certificate carries a `CSP_ID` admitted by the release's entry in the contract with the deployer and miner code (overview section 6.6). The seller wallet then needs no deployment answer. The admitted `CSP_ID` values are the `csp_ids` of the release, which the contract with the deployer and miner code sends to the SNP verifier contract with `admit`; the verifier contract decides the VLEK path, and `VerifiedTee` carries no `CSP_ID`. Every check of section 20.2 and the owner binding still apply. TDX reports and VCEK-signed SNP reports need the deployment module's answer (section 22.6). No other provider signature is required.

The code has policies A and B: B checks pinned lists of hashes of the PPID or of nonzero `CHIP_ID`s; A checks no separate provider proof. C and DCEA are rejected as unsupported. With `nitro` evidence, A checks nothing extra and B rejects with `provider_rejected`, because Nitro evidence has no hardware identity.

The core authenticates VLEK chains and requires a nonempty `CSP_ID`, else `invalid_snp_evidence` (`crates/tee-miner-verifier/src/snp.rs`).

### 20.4 Technical test and cost

Before deployment every backend is built for the actual Acki Nacki WASM target, each in its own contract type, and passes positive and negative tests, including the `unsupported_evidence` refusal of another platform; memory and the maximum evidence/collateral size are measured.

The cost is set separately and is verified by measurement, independently of the runtime's fuel limits:
- The accounting unit is wasmtime fuel per call, separately for the selected SNP `verify`, `prepare-collateral` and `verify-cached` paths. TDX retains the same measurement design for later qualification. The measurement is made with the AVM SDK, on the same wasmtime and with the same engine configuration as the target runtime: the native caller builds of `bench/verifier` run in the runtime harness of `tests/tee-verifier/runtime`. Compilation is not part of the measurement. Record actual measured total FUEL for each native call and its measured memory and evidence bounds. Per-function profiling is an optional diagnostic for optimization, not a release requirement or an AVM SDK feature dependency. Nitro has only `verify`, measured and reported in the same way.
- Cryptography on wasm32: ECDSA verification computes the sum of two scalar products in one pass (wNAF or Shamir); big-number arithmetic does not call the software 64×64→128 multiplication (`__multi3`): 32-bit digits for RSA, 64-bit limbs only with wide-arithmetic enabled; a root of trust pinned in the policy by hash is not additionally checked by its own signature; each certificate, revocation list, report and attestation document is parsed once. The signature check works on public data, constant time is not required.
- A change to a library or the runtime that changes the cost is accompanied by a new measurement; acceptance of overview §14 does not pass without these numbers.


## 21. Seller program, buyer client and market contracts: requirements

The spot order book, the stream contract, the Boosts contract, the mining root contract, the standard wallet that holds a seller's registration, the seller program and the buyer client are specified in `TEE_Market.md`; the verifier contracts are built in this repository (§20), as is the `miner.order` deployment-order contract. All are written in this repository in Rust, and the contracts are AVM Rust contracts. This section lists only what the miner's release requires of the seller program.

| Part | Requirement |
|---|---|
| The miner program | A separate program in its own container per this specification, with the release's provider plugins |
| Release image | The seller program's container is part of the miner release; a key file in the image or given to the seller program means refusal (§16 item 1 covers the temporary file a program writes for one AVM SDK call); no env |
| Provider calls | Every provider call is the miner's `POST /v1/infer` with the request's `context`; certified outcomes enter P12 |
| Build | Mock provider variants are excluded from the TEE build |
| Models | Models and canonical endpoint URLs are from actual authenticated owner grants and discovery in core status; the seller cannot supply upstream credentials or an unchecked alternate endpoint on each request |
| Keys | The TLS key is created in the TEE at the first start, kept in the seller program's sealed state (§10.12) and enters the manifest; the seller's wallet key arrives in the seller program data `wallet`. Creating and funding the seller's wallet stay outside the TEE |
| Owner's client outside the TEE | The owner's steps: attestation verification, the signed binding, passing secrets |

The seller program signs its calls to the market contracts, including the delivery of invoices to the stream contract, with the seller's wallet key; its public key is `wallet_ed25519` in the key manifest (§10.5). What a call states for the seller is also signed inside the TEE: the invoice list (§10.8) or the buyer refusal certificate (§12.3), the attestation and the owner binding in `verify`, the offer in `sell`, signed by the miner key (§10.10), and the encrypted endpoint in `handover`, signed by the miner key (§10.11); the other calls carry no responsibility of the seller (`TEE_Market.md` §3).


## 22. The deployment module

A normal build runs the order worker beside the operator API and reads orders from a Block Manager of the network and sends answers only through the network nodes named in its network settings (`TEE_Market.md` 3.1, D1); it has no other chain path.

`GET /v1/status` reports `order_worker` with `snapshot_error` and `wait_error` as fixed labels or `null`; these fields contain no raw error text, credentials or request contents.

The deployment module takes paid orders from the chain and returns signed answers, so deployment does not depend on an operator connection. It is a separate program built on the miner core (overview section 6). It reuses `sign`, `kem`, owner binding, secret handling, the key manifest and attestation, with console plugins instead of inference plugins and no inference endpoint. Sections 22.1–22.4 concern deploying and certifying the target miner, including the module's outbound connection to it. A deployment starts only from an order on chain, a `deploy.order` event of its module operator's order contract `miner.order`, whose address the module computes from its owner binding (`TEE_Market.md` K1), which the module reads from a Block Manager of the network (`TEE_Market.md` 3.1); its signed answer goes through the module's own wallet to the Nitro verifier contract, which checks it and sends it to the seller wallet that placed the order (`TEE_Market.md` 4.10, R2, V12, D1 to D3). Section 22.5 specifies the module's own operator transport and the authorization of its remaining operator calls: the module attests its own TLS key in a strict manifest v2 and serves only TLS 1.3. Section 22.6 specifies the signed answer of a deployment and the restart rule. The module also follows the Nitro verifier's successful K4 code selections and authenticated policy openings, and `tee.verifier.times` events (`TEE_Market.md` D1): it exits, so that its restart makes a new key, when a passed critical `nitro` change has an `effective_at` later than its start, the newest block time of the first event view it accepted, and answers its own `POST /v1/attest`, through which it registers, only while its event view is at most that contract's `challenge_s` (`TEE_Market.md` V11) behind, else `503 not_ready`; from that `effective_at` on its registration no longer counts (`TEE_Market.md` V8). It also exits, so that its restart makes a new key, when the latest `tee.release.added` names a module release other than its running image (`TEE_Market.md` K3, D1). A shorter event replay leaves the module using its last accepted event view for outstanding work until the event source catches up. The module follows its event view in the background while it deploys. Loading an account session does not authenticate later callers of the module's operator API; only the bound module operator's per-request signature does.

**Where it runs.** Only in AWS, as a Nitro Enclave [30]. An enclave is a separate VM without a disk, a console or a network, which the Nitro hypervisor cuts off from the parent instance; AWS measures the enclave image (EIF) into PCR0–PCR2 and signs an attestation document: CBOR, COSE_Sign1, ECDSA P-384, a certificate chain up to the root of the AWS Nitro Attestation PKI. An ordinary EC2 instance with SEV-SNP does not fit: its hardware measurement covers only the AWS OVMF firmware, and the code from the AMI is not part of it [28]. The parent instance is any from the table of supported AWS types: the T family is not supported, on Intel/AMD at least `.xlarge` (4 vCPU), on Graviton at least `.large` (2 vCPU); the enclave is allotted 1–2 vCPUs and at least 1 GiB. The enclave has no network. The parent instance forwards its TCP port 8700 to the enclave's vsock port 8700 for the operator API and relays the module's outbound connections: the module writes one `host:port` line to the parent's vsock port 8701, and the parent connects to that destination, whatever it names, because it cannot know in advance the block producer to which the AVM SDK follows. The module names only the console origins packaged in the image, the AMD KDS origin of section 22.4, a deployed miner's public address on the port of its launch data for section 22.1, the network nodes of its network settings, the block producers behind them and the Block Managers its release names (`TEE_Market.md` 3.1), and for section 22.1 it connects only to a miner address. A miner address is an IPv4 address outside every IANA special-purpose block, or an IPv6 address in its RFC 5952 form inside `2000::/3` and outside every IANA special-purpose range, globally reachable or not, so NAT64, 6to4 and Teredo addresses, which carry IPv4 addresses, are refused. The parent also relays the module's connections to those nodes and to the Block Managers: the module reads the order events from the Block Manager and sends its wallet's messages through the nodes, as the seller program does (`TEE_Market.md` 3.1, D1, D2). TLS terminates inside the enclave; the parent sees only ciphertext. The attestation document replaces the SNP report: the module puts the hash of the key manifest into `user_data`, the verifier contract's one-time number in `nonce`, and its own `kem` key into `public_key`. The module registers (`TEE_Market.md` V8, W3) with `release_id` = SHA-256 of the image's 48-byte PCR0 and `nitro` evidence without `provider_evidence`. The `nitro` verifying contract is the third contract type beside SNP and TDX (section 20): it checks the COSE signature and the chain to the AWS root pinned in the policy, the certificates' validity at chain time, the refusal of debug mode (zero PCRs) and the full 48-byte PCR0 against the admitted versions. A VLEK with `CSP_ID` (OID `1.3.6.1.4.1.3704.1.5` [29]) is not needed for the module and remains a form of cloud proof for miners where the cloud provides it.

**Versions.** The module version is the `release_id` of its image. The source code of each version is stored on the chain, in a GOSH L1 repository; the image is built from it reproducibly (two independent builds give identical bytes, as for the miner UKI in §18, item 6), and its entry in the contract with the deployer and miner code binds the `release_id` to the code snapshot hash. The GOSH multisig adds a version only when its code is on the chain; the contract keeps the snapshot hash and does not read the repository, so anyone can compare the two. The entries in the contract with the deployer and miner code are the admitted versions with their measurements; a new console plugin or any change to the module is a new version and a new registration. `DeployCert` carries `module_release_id`; the Nitro verifier contract accepts the answer that carries the certificate if the module's registration names that version (`TEE_Market.md` V12); no version or certificate can be revoked.

**Console plugin** (a crate per provider, connected as in §11.3, network only through the profile's `Origins` under §11.4):

```rust
#[async_trait]
pub trait ConsolePlugin: Send + Sync {
    /// The exact bytes of the plugin's adapter, whose SHA-256 is the `adapter_release_id`
    /// of its hosting profiles for a sandbox (GOSH_Sandbox_Extensions.md X14).
    fn adapter(&self) -> &'static [u8];
    /// Provider identifier, for example "vpsbg".
    fn name(&self) -> &'static str;
    fn check_profile(&self, profile: &Profile) -> Result<(), String>;
    /// Activate a console session using the module operator's account credential.
    /// The second value commits to the console tenant. It is given only if the console proves
    /// the tenant and the right to see all its resources and operations.
    async fn activate(&self, net: &Origins, profile: &Profile,
                      credential: Zeroizing<Vec<u8>>) -> Result<(Session, Option<[u8; 32]>), PluginError>;
    /// Order a machine, or take the existing machine the module's plan names, upload the
    /// release image and start it. A failure names its step and the console IDs
    /// it obtained (section 22.6).
    async fn deploy(&self, net: &Origins, session: &Session, image: &[u8],
                    plan: &serde_json::Value, label: OrderLabel<'_>, progress: &dyn DeployProgress)
                    -> Result<Machine, DeployFailure>;
    /// Observe the machine's running state, console-reported address and the image the console reports it booted from.
    async fn inspect(&self, net: &Origins, session: &Session, machine_id: &str)
                     -> Result<Machine, PluginError>;
    /// Stop this exact machine and confirm that it is no longer running.
    async fn stop(&self, net: &Origins, session: &Session, machine_id: &str)
                  -> Result<(), PluginError>;
    /// Check through the console, without mutation, whether this exact machine may be reused (section 22.6).
    async fn check_reuse(&self, net: &Origins, session: &Session, machine_id: &str)
                         -> Result<(), PluginError>;
    /// All machines and images of the account that carry the order's label (section 22.6).
    async fn find(&self, net: &Origins, session: &Session, label: &str)
                  -> Result<ConsoleResources, PluginError>;
    /// The result of every operation submitted for this order, also before a restart;
    /// `None` if the console cannot account for all of them.
    async fn order_operation_results(&self, net: &Origins, session: &Session, label: &str)
                                     -> Option<Vec<ProviderOperationResult>>;
    /// Delete this exact unused machine to remove a failed attempt's cost (section 22.6).
    async fn delete_machine(&self, net: &Origins, session: &Session, machine_id: &str)
                            -> Result<(), PluginError>;
    /// Delete this exact old image to remove a failed attempt's cost (section 22.6).
    async fn delete_image(&self, net: &Origins, session: &Session, image_id: &str)
                          -> Result<(), PluginError>;
}

/// `image_id` names the release image that `deploy` uploaded and started; `inspect` gives the image the console reports the machine booted from, `None` only when the console names none, and in `launch_sha256` the SHA-256 that the console reports of the machine's launch data, `None` for a machine without them.
pub struct Machine { pub machine_id: String, pub address: String, pub running: bool,
                     pub image_id: Option<String>, pub launch_sha256: Option<[u8; 32]> }

pub struct DeployFailure { pub step: DeployStep, pub error: PluginError,
                           pub machine_id: Option<String>, pub image_id: Option<String> }
pub enum DeployStep { Request, Order, Upload, Start }
/// The order's label, and the public launch data of its machine: the 40-byte locator of the
/// order and the port that the module chose.
pub struct OrderLabel<'a> { pub digest: &'a str, pub locator: [u8; 40], pub port: u16 }
pub enum ProviderOperationResult { Succeeded, FinalRefusal, NoEffect, Unknown }

/// `deploy` records each step it reaches and the console IDs it has, as the console confirms them.
pub trait DeployProgress: Send + Sync {
    fn record(&self, step: DeployStep, machine_id: Option<&str>, image_id: Option<&str>);
}

pub struct ConsoleResources { pub machine_ids: Vec<String>, pub image_ids: Vec<String> }
```

The hosting provider whitelist consists of the console plugins compiled into the module image (connected as in §11.3) and the profiles with the `origins` of their consoles in the same image; the module accepts nothing else. A plugin profile is as in §4, without `models`: the `origins` of the console (for VPSBG, its panel) and the `params` of the default plan. The module operator's account credentials arrive as a `provider_credential` secret with `target` = the provider id (§9.4). The first plugin is `vpsbg`: ordering a machine, uploading the UKI into Measured Boot, starting, reading the address; the exact console calls are fixed at implementation from its API and checked by a live run (§18).

**Module API** (the module operator; port 8700):
- `GET /v1/status`: as §9.1, with the field `providers` instead of `profiles`: for each plugin, `ready` and the list of admitted miner `release_id`s that are in the module image.
- **Deployment order.** The module takes paid orders only from the chain, so the operator API cannot start an unpaid deployment. A deployment starts from an open order, a `deploy.order` event of its module operator's order contract with the hosting provider's `name` and `release_id` (`TEE_Market.md` R2, D1); the order carries no plan; the operator API has no deployment call. The module selects the policy-admitted UKI bytes from its own image, verifies their SHA-256, and calls the console plugin's `deploy`. It obtains the new machine ID and expected public IP exclusively from the authenticated console result. It waits for the miner's certificate and HTTPS API, trying the miner and inspecting the machine at the console until the miner answers, performs the complete checks in section 22.1 and compares the verifier's authenticated release ID with the requested release. It then signs DeployCert and answers the order with it, `machine_id`, `image_id` and `address` (section 22.6). Unknown provider or a requested release absent from the module image answers `not_found` at step `request` before console mutation, console failure `provider_error`, including the console reporting the started machine not running, which ends the wait, and a measurement/release mismatch follows section 22.2. Every failure answer names the failed step and the console IDs the deployment obtained (section 22.6). The UKI SHA-256 is not compared directly with a raw SNP launch measurement. The console plugin's Measured Boot selection completes when the console reports that machine unlocked, running and booted from the selected image; it follows the selection by section 22.7, because the console can keep its restart lock for several minutes after the guest has booted. The plugin's order of a machine completes when the console reports the machine active and unlocked with its address; until then the plugin inspects the order, and never reissues it, because a second order would buy a second machine. It fails at step `order` with `provider_error` only when the console refuses the order or reports it failed; an inspection that gets no answer, HTTP 429 or an HTTP 5xx is repeated at the next one. The module builds the plan itself: the `params` of the default plan of that provider's profile in its image, or exactly `{"server_id":<positive integer>}` when it reuses the machine of a failed attempt of the same order (section 22.6), which deploys onto that existing machine of the module operator's account instead of ordering one: the console plugin orders nothing, inspects that exact machine, uploads the release UKI, selects it in Measured Boot and restarts the machine, taking the machine ID and public IP from the authenticated console. A machine that does not exist in the account or does not support SEV-SNP is refused before any mutation, so no image is left behind; a machine that the console keeps locked is asked about until it is unlocked. Everything after the plugin's `deploy` is unchanged, including the checks of section 22.1, DeployCert, and the section 22.2 shutdown of that machine after a mismatch. A deployment runs to completion once it starts: the order, the readiness wait, the checks of section 22.1 and DeployCert signing, or the shutdown of section 22.2 after a mismatch; the seller can bind the running miner at any time (section 9.2). Running to completion does not extend to the module's own termination: on SIGTERM the module exits at once and drains nothing, and after restart it answers the interrupted order with a failure only after D3 reconciles possible old submissions (section 22.6). In a Nitro Enclave the host cannot signal the module: its stop is the enclave's termination (`nitro-cli terminate-enclave`), which, like a crash, drains nothing either.
- `POST /v1/recheck` gives a machine a new DeployCert. A machine needs it when a critical `nitro` change raised `nitro_epoch` and so voided the old hardware authority, not the paid machine lineage its seller wallet keeps (`TEE_Market.md` K4, W3), or when its hardware changed, so that its DeployCert no longer names it. A module restart, a new module key or a new module release alone needs no recheck. It takes `{"provider":"<provider id>","machine_id":"<id>"}`. It stays an operator call of the bound module operator for one machine. Besides its HTTPS answer to the operator, a successful recheck sends its DeployCert on chain as a success answer of section 22.6 with `order` 0 and the wallet of the order that delivered the machine, which the module finds by matching the provider on the authenticated original paid `deploy.order` (its provider name) and the machine digest on its successful `deploy.result` from the fixed Nitro verifier, joined by module operator, nonzero order and original wallet. Require exactly one established original paid order and wallet after deduplicating identical successes; incomplete or ambiguous lineage answers `404 not_found` and sends no native success. Its `image_id` is the image that the authenticated console reports the machine booted from, and when the console names none the recheck fails with `provider_error` and sends no answer (`TEE_Market.md` D2, V12). Nothing is sent on chain for a failure, and the module does not repeat a recheck. It obtains that exact machine's current IP from the authenticated console and repeats all of section 22.1 with a fresh challenge before issuing a new DeployCert. It accepts no caller-supplied IP, TLS key or verification result. Recheck does not automatically stop an existing machine on failure.

**`DeployCert v1`.** The signed data, 156 bytes: `"TDC1"` (4) ‖ `module_pubkey` (32, the module's `sign` key) ‖ `module_release_id` (32) ‖ `provider` (16, ASCII, padded with zeros) ‖ SHA-256(`machine_id`) (32) ‖ `hw_identity` (32: the SHA-256 of the `CHIP_ID` of the SNP report or of the PPID for TDX) ‖ `deployed_at` (8, u64 big-endian, Unix seconds). `sig = Ed25519(sign, SHA-256(preimage))`. The certificate goes into the module's answer (section 22.6); the Nitro verifier contract accepts the answer of a module registered with an admitted `module_release_id` if its signature verifies and the `CHIP_ID` is not all zero (`TEE_Market.md` V12), and the miner registration passes if its report's `hw_identity`, computed the same way, equals the one of the seller wallet's answer. The seller wallet retains the original paid operator/order, signed provider/machine-ID digest and last accepted certification metadata under M W6 even across a critical Nitro epoch. The epoch boundary invalidates the old hardware authority, not this lineage. While still valid, renewal on the same machine needs no new certificate; afterward W6 requires a matching newer recheck. Several instances of a module of one version are equal. `module_release_id` is the module's own `release_id`, SHA-256 of its PCR0, which the module reads from the NSM at startup; the module does not start without it, and no packaged input supplies the value. A target whose verified evidence is `nitro` has no hardware identity and receives no DeployCert: the module answers as for invalid evidence.

**Tests** (§18, item 10): the answer of a registered module of an admitted version is accepted, and a miner with the `hw_identity` of its certificate registers; another chip gives a refusal of the miner registration, and an unknown version and an invalid signature give a refusal of the answer. A module registration with an enclave document in debug mode, with a foreign root, an expired chain or another PCR0 is rejected. The `vpsbg` plugin passes a live run on a real account: ordering, UKI upload, launch, attestation, the certificate, `recheck`.

### 22.1 Authenticate the target connection and attestation

The module connects to `https://<console-IP>:<port>/v1/attest` using the literal expected IP (bracketed for IPv6) and the port of the launch data. The certificate is self-signed (section 8.1) and proves nothing by itself; an IP asserted by the peer is insufficient. The network path and the parent's vsock relay are untrusted byte transports; TLS terminates in the module and the miner.

The module generates an unpredictable 32-byte challenge and obtains both the evidence and the peer's leaf certificate from that same response connection. It runs the ordinary shared verifier with its own challenge, trusted policy, collateral and validation time. It then requires strict manifest v2, verifies that the exact manifest bytes hash to the returned `key_manifest_hash`, and compares `tls_spki_sha256` with `SHA-256(DER SubjectPublicKeyInfo)` extracted from that connection's leaf certificate. The hash is taken from the validated evidence, never from a status reply or an HTTP-supplied verification boolean. Use a full certificate-bearing TLS handshake for each certification attempt; initially disable TLS session resumption and 0-RTT.

Only a successful certificate check, hardware/manifest check, TLS-key match and admitted-release check authorize signing DeployCert. A missing peer certificate, v1 target manifest, malformed hash, wrong IP, wrong key, invalid chain, invalid evidence or unissued nonce issues no certificate. TLS/transport readiness failures and a `503 not_ready` attestation answer (§9.3) are retried with fresh challenges until the miner answers or the console reports the machine off, one try after another; there is no HTTP fallback, redirect or relaxed verifier. A connected response with invalid evidence or a key mismatch, with a body above 64 KiB or with a leaf certificate above 64 KiB returns 502 without certification; the module reads no more of it. TLS or key-binding failures do not trigger the measurement-only shutdown rule.

This establishes an authenticated association under the stated provider and network assumptions: console machine ID to expected IP and port, and the live TLS key of that connection to the freshly attested miner. It does not protect against someone who controls the network path between the module and the machine and leads the module to another genuine miner.

The admitted provider/address policy must explicitly account for that boundary; if it requires protection against these cases, this TLS design alone does not meet that policy. A fresh report nonce does not silently supply the missing assignment proof. Neither this association nor the hardware report independently proves physical location against a dishonest provider. The existing guest-clock limitation in section 16 item 8 remains explicit.

### 22.2 Stop a newly deployed machine after a mismatch

The shutdown trigger is the existing measurement/release rejection: `MeasurementRejected`, `ReleaseRejected`, or a verified release that differs from the installed release or is absent from the bundled release set. On these paths, the deployment emits no DeployCert and calls `ConsolePlugin::stop` using the exact newly created machine ID, provider and credential session captured by that deployment. A concurrent credential replacement must not redirect this operation to a different session or account.

**Wrong host.** A newly deployed machine on a host that the packaged policy does not admit is stopped the same way and replaced within the same attempt, because only a new machine can be placed on an admitted host: retrying the same machine cannot change its host's processor, firmware or platform state. The SNP report that the machine returned decides it, in two cases. A packaged SNP platform row applies to a report when the report's CPUID family and model name the row's processor product and, if the row names a CPU stepping, the report's `CPUID_STEP` equals it (report version 3 or later); an earlier version carries no CPUID, and only the rows that name no stepping apply to it. The verifier selects rows this way for both admission and this test (section 20.2). First, some packaged row has the ARK of the report's supplied collateral (section 22.4), or, for a report without one, the ARK of a packaged collateral, and none of those rows applies, while the verifier answers `InvalidSnpEvidence`: the CPUID names a product or a CPU stepping without such a row, a product without packaged collateral included, or a processor that the pinned AMD SEV library cannot identify, or the report carries no CPUID and every such row names a stepping. A report that carries no CPUID (version 2) gets no lookup (section 22.4), so this test also judges its version, which the host firmware sets: it is a wrong host as well when no such row that applies to it allows that version. A signed report reaches `PolicyRejected` only under a certificate of a packaged product. When no packaged row has such an ARK, as after an ARK rollover applied to only one of a product's policy and collateral, the packaging and not the host is at fault: the product is absent, which gives no lookup (section 22.4), and the attempt fails with `provider_error` and no shutdown. Second, the verifier answers `PolicyRejected`, and among the applying rows whose ARK is the collateral's, some row admits everything the report carries except the host's own state, and every such row refuses that state. The host's own state is: the report version, which must be one of the row's `allowed_report_versions` (a version above them as well as below them, since the host firmware sets it); `REPORTED_TCB` and `LAUNCH_TCB`, which must meet the floor `min_reported_tcb` in every component; the bits that the row requires in `CURRENT_MIT_VECTOR`, `LAUNCH_MIT_VECTOR` and `PLATFORM_INFO`; and the TCB status of section 20.2, where a `REPORTED_TCB` below the minimum `up_to_date_tcb` is `OutOfDate` and is refused when the TCB policy names no `OutOfDate` rule, names one without a grace deadline, or its grace deadline has passed. A refusal of the report's launch (VMPL, the guest `POLICY`, the signing key type, the masked chip key, a TCB format of another product) is no wrong host, and neither is a row that names an FMC for a product without one or the reverse. The first test runs on the report as returned and before any VCEK lookup (section 22.4), because a product without a packaged ARK cannot be authenticated and a stepping without a row is admitted by no row even when authenticated. Nothing proves at this point who sent the report, so someone who controls the network path between the module and the machine can name a false product or stepping. A false product or stepping never authorizes a certificate. On a wrong host the deployment emits no DeployCert: after confirmed shutdown it deletes that machine and its image at once (section 22.6) and orders a replacement after the growing pause of market D4 when another attempt is due. The shutdown and the deletions use the credential session that owns the machine (a reused machine's), and the new machine is ordered with the provider's current console credential; without one, the attempt fails at step `request` with `not_ready`, as an attempt without a credential. A second wrong host in succession ends an undelivered sandbox order at `certify` with `repeat_policy_rejected` and the last machine's IDs. A miner order keeps replacing wrong hosts. The reason is the same for both cases above: the module decides by the packaged policy in both, and the core's `invalid_snp_evidence` of the first case also names forged or broken evidence, so it would not state the reason. A failed or unconfirmed shutdown answers `provider_error` at step `stop` and orders no further machine. `POST /v1/recheck` on a wrong host fails like any other recheck failure, `502 provider_error`, and stops nothing. Every other `PolicyRejected` or `InvalidSnpEvidence`, and every lookup, collateral, timeout or network failure, keeps its code and authorizes no shutdown.

`stop` returns success only after console inspection confirms that the same machine is no longer running. An accepted shutdown request is not confirmation. After confirmed shutdown, answer `measurement_mismatch`. If stopping fails or cannot be confirmed, answer `provider_error`; never claim success or issue a certificate. Other verifier failures and recheck failures do not authorize shutting down arbitrary existing machines. `inspect` remains read-only.

For VPSBG, validate the exact positive machine ID, inspect it and, if it is running, submit [`POST /v1/servers/{id}/stop`](https://docs.vpsbg.eu/api/servers/stop) through the pinned console origin and captured session. Follow it by section 22.7 until the validated running state of that same ID is false. A machine already confirmed stopped needs no POST. Wrong IDs, malformed states and a console refusal are errors. Do not delete the machine, disk or image and do not add a force-poweroff fallback.

The module deletes unused resources separately after the failure answer and before the next attempt, so failed attempts do not leave costs behind (section 22.6). The earlier no-deletion fallback rule concerns only mismatch handling: deletion cannot stand in for confirmed shutdown, change its answer code or authorize a certificate. Exact machine, provider, captured session, confirmation and shutdown bounds remain unchanged; `recheck` does not initiate these deletions.

### 22.3 Required acceptance coverage for HTTPS and shutdown

Independent tests are specified and frozen before product implementation. They must cover:

1. Exact canonical manifest vectors and unchanged REPORT_DATA/evidence/SDK output formats; rejection of version 1, unknown fields, an absent TLS hash and malformed hashes. A genuine end-to-end positive requires a hardware report; editing a signed fixture is not a substitute.
2. An HTTPS miner whose in-process TLS key matches its attested v2 manifest; rejection of a different certificate SPKI, stale or wrong challenge, and a genuine report with manifest version 1.
3. Connection-associated certificate extraction, refusal when it is absent, no redirect/HTTP fallback/verification bypass, and no arbitrary public-key or trust-root installation through runtime data, operator API or tool sockets.
4. ACME IP issuance, correct CSR/key match, the restricted port-80 challenge handler, fixed-origin enforcement, renewal at half lifetime, bounded retries, atomic chain replacement, unchanged manifest on renewal, refusal after expiry, and new keys after a restart without the sealed state (section 6.1). A local CA is test-only; it does not qualify public issuance or hardware.
5. A complete local console-to-HTTPS-miner workflow and recheck, with certificate issuance included in the wait for readiness. Hardware qualification separately exercises the real canonical image, public IP issuance and genuine v2 evidence. Neither localhost success nor the existing v1 fixture establishes that qualification.
6. Tests keep mismatch shutdown separate from deletion to preserve its exact-machine guarantees. Exact-machine shutdown after each mismatch class, confirmation before `measurement_mismatch`; for each wrong-host case (a report product or CPU stepping without a packaged row or a processor the AMD SEV library cannot identify; a report version that is not one of the allowed versions, a `REPORTED_TCB` or `LAUNCH_TCB` below the floor, a missing required `CURRENT_MIT_VECTOR`, `LAUNCH_MIT_VECTOR` or `PLATFORM_INFO` bit, or `OutOfDate` without a rule, without a grace deadline or after it) the confirmed shutdown, the deletion of that machine and its image within the attempt and the new machine, continued replacement for a miner and the D4 repeated failure at `certify` for a sandbox; no shutdown for launch refusals, for other `PolicyRejected` refusals and for lookup failures, `provider_error` on a refused shutdown, no request repeated before the console's state shows that it was not taken (section 22.7), no deletion inside the shutdown and no forceoff fallback, preservation of the captured credential session, and no automatic shutdown on recheck or unrelated failures. Existing inference and secret-handling assertions remain intact. A deployment started from an order event completes, including a section 22.2 shutdown after a mismatch; deletion occurs separately after its failure answer and before the next attempt (section 22.6), never as a shutdown fallback. After a successful deployment, `POST /v1/recheck` returns a DeployCert for the deployed machine.
7. A deployment onto an existing machine that the module reuses with the plan `{"server_id":…}` (section 22.6) orders nothing, uploads and selects the image only for that machine and then follows items 5 and 6 unchanged. It is refused before any mutation: a `server_id` that is not a positive integer or is combined with other plan fields with `rejected_by_plugin`; a missing machine, a machine outside the account, a machine without SEV-SNP and a locked machine with `provider_error`.
8. Measured Boot selection, for an ordered and for an existing machine: a restart lock completes the deployment when it clears, however long it lasts, and the selection request is repeated only where section 22.7 repeats it.

### 22.4 Obtain the VCEK for a newly assigned SNP processor

The module must be able to verify a newly ordered VPSBG SNP machine whose chip, reported TCB or processor product differs from the packaged VCEK. The module packages the ARK, ASK and CRL of every product that has a VCEK row in its packaged policy, each with one VCEK of that product; the packaged policy has the rows of a product only when each packaged release has an expected measurement for that product (section 3.5), so that a host of a product without one is a wrong host (section 22.2) and not a measurement mismatch. The supplied collateral of a UKI `sev-snp` report of version 3 or later is the packaged collateral of the report's product (below), the first whose VCEK certificate names that product; such a report without a product, or whose product has no packaged collateral, has none and fails its first verification as `InvalidSnpEvidence`. A report of version 2, which names no product (it carries no `CPUID_FAM_ID` and `CPUID_MOD_ID`), is supplied the packaged collateral only when the module packages that of a single product; otherwise it has none. Other evidence, the dstack form included, is verified with the first packaged collateral. The packaged policy remains authoritative; the packaged ARKs, ASKs and CRLs are retained and authenticated under that policy as described in sections 7.3 and 20.1. A matching VCEK is public, untrusted collateral; obtaining it does not authorize a platform, release, key or cloud placement.

First run the ordinary verifier with the supplied collateral. Success needs no network lookup. Only `InvalidSnpEvidence` permits one VCEK lookup for the same evidence, issued nonce and HTTPS response certificate, followed by one complete verification with the original policy and current validation time. That error also covers invalid issuer collateral or report signatures: it is not a claim that only the VCEK was wrong. The second verification must retain every existing signature, issuer, revocation, time, TCB, measurement and manifest check. Other initial verifier errors do not trigger a lookup; TDX and VLEK verification keep their existing supplied-collateral paths.

The lookup belongs to the deployment module, uses the existing `Origins` transport, and has the single compiled origin `kds: https://kdsintf.amd.com`. It has no account credential, runtime URL, caller-selected trust root or separate HTTP endpoint. Decode the bounded UKI `sev-snp` report with the pinned `sev` parser; the report's product is the one that parser identifies from its `CPUID_FAM_ID` and `CPUID_MOD_ID`, and supported product names are exactly `Milan`, `Genoa` and `Turin`. That product must be the unique VCEK product among the packaged SNP policy rows whose pinned ARK digest matches the ARK of the report's supplied collateral. A report without these fields (every report of version 2) or without supplied collateral, an unidentified processor, and an absent, ambiguous or other VCEK product give no lookup. Report fields are lookup hints until the complete verifier authenticates them. Refuse lookup for a different evidence form, unsupported report version, VLEK or masked/non-concrete chip identity.

Send one `GET /vcek/v1/{product}/{hwid}?blSPL={bootloader}&teeSPL={tee}&snpSPL={snp}&ucodeSPL={microcode}`. Product is the fixed selected name, TCB values are decimal bytes from `REPORTED_TCB`, and HWID is lowercase hex of the report's 64-byte CHIP_ID for Milan/Genoa. Turin instead uses the first eight bytes, requires the other 56 bytes to be zero, and appends `&fmcSPL={fmc}` from its mandatory reported FMC byte. The same lookup sends one `GET /vcek/v1/{product}/crl` for AMD's current revocation list. Do not take paths, query fragments or certificate URLs from peer data.

Require HTTP 200 and a nonempty DER certificate of at most 16,384 bytes or a nonempty DER CRL within the verifier's CRL bound, bounded while streaming rather than after collecting an unbounded body. Use ordinary TLS verification, no proxy or redirect, and no credential header. The complete lookup, including headers and body, has no time of its own: it ends with its answer or its connection. Replace only `vek_der` and, when the fetched CRL is signed by the packaged ARK and currently valid, the CRL in a per-attempt copy of the supplied SNP collateral; otherwise the packaged CRL stays; do not mutate shared policy, the packaged issuer chain or CRLs, or retain a new cache.

A VCEK lookup without an answer (none at all, a broken one, HTTP 408, 429 or 5xx) decides nothing: the miner is asked again with a fresh challenge. A refused or malformed VCEK response, unsupported lookup metadata, or failed subsequent collateral/report authentication answers `provider_error` for a deployment (section 22.6) and `502 provider_error` for `POST /v1/recheck`, with no DeployCert and no automatic shutdown. A report to which no packaged row with the ARK of its supplied collateral applies (for a report without one, no row with the ARK of a packaged collateral), such as one whose product or CPU stepping has no such row, is a wrong host (section 22.2) and gets no lookup, and so is a report of version 2 whose version no such row that applies to it allows. When no packaged row has such an ARK, the product is absent: an absent or ambiguous product gives no lookup, and the deployment answers `provider_error` with no shutdown. A subsequently authenticated measurement/release rejection, and a subsequent `PolicyRejected` of a wrong host, still follow section 22.2. The lookup does not make an expired packaged issuer profile usable: ARK/ASK expiry or rollover, and CRL expiry when the lookup brings no valid CRL, fail closed under the existing verifier. Automatic issuer-chain refresh is not required by this first-stage VCEK lookup.

Before implementation, freeze independent offline tests for a different chip, a different reported TCB and a different product, each report verified with its own product's packaged collateral, the exact product/HWID/TCB request, fixed-origin and credential isolation, the two bounded GETs, body limits, a lookup without an answer asked again, an expired packaged CRL with a valid, a wrongly signed and no fetched CRL, malformed/wrong-chip/wrong-TCB certificates, expired or revoked packaged issuer collateral, and unchanged mismatch/shutdown behavior. Exercise successful deploy and recheck through the actual local HTTPS/KDS transport with synthetic signed reports and certificates. Existing genuine fixtures stay unchanged; synthetic success is not a new hardware qualification.

### 22.5 The module's own operator API

**Transport.** The module serves its operator API as HTTP/1.1 over TLS 1.3 on TCP 8700. TLS terminates inside the module process. There is no plaintext listener, HTTP fallback or TLS-terminating proxy; the parent instance's vsock proxy and the network are untrusted byte transports. Before the API opens, the module generates its TLS key inside the TEE and keeps it only in process memory. Its key manifest is strict manifest v2 (section 5): `tls_spki_sha256` is the SHA-256 of that key's DER SubjectPublicKeyInfo, in the same format as the miner's. The module presents a self-signed certificate for that key, as the miner does (section 8.1). Session resumption and 0-RTT are disabled.

**Client rule.** An operator client sends `POST /v1/attest` with a fresh 32-byte challenge and verifies the evidence under section 7.3 with its own policy, collateral, challenge and validation time. It requires strict manifest v2 whose exact bytes hash to the verified `key_manifest_hash` and compares `tls_spki_sha256` with the SHA-256 of the SubjectPublicKeyInfo in the leaf certificate of that same response connection. Afterwards the client accepts a TLS 1.3 connection to the module only if the leaf's SubjectPublicKeyInfo hashes to the attested value and the handshake signature verifies under that key; certificate chains, names and validity dates carry no authority. A mismatch fails before any request is sent. A status reply, a v1 manifest or a genuine report relayed over a connection with another key is insufficient.

**Request authorization.** `GET /v1/status` additionally returns `request_nonce`, 32 bytes from the module's CSPRNG. `POST /v1/recheck` carries the headers `request-nonce` with that value and `request-sig`, an Ed25519 signature by the bound operator key (section 9.2). Both use lowercase hex (section 8.1):

```
digest = SHA-256( "tee-deploy/v1/request" ‖ 0x00
                ‖ u8(len method) ‖ method      "POST"
                ‖ u8(len path)   ‖ path        "/v1/recheck"
                ‖ SHA-256(body)                exact request body bytes
                ‖ nonce )                      32 bytes
request-sig = Ed25519(operator secret, digest)
```

Before it parses the body or makes any console request, the module checks in this order:
1. Owner binding is complete, otherwise `409 no_operator`.
2. Both headers are present as canonical lowercase hex of the exact length, otherwise `401 bad_signature`.
3. `request-nonce` equals the current value, otherwise `409 stale_nonce`.
4. `verify_strict` accepts `request-sig` over `digest` under the operator key, otherwise `401 bad_signature`.
5. The module retires the value and issues a new one.

The body, provider and readiness checks and all later results of section 22 then apply unchanged. Acceptance consumes the value even if the recheck then fails, so each signature is single-use and its replay returns `409 stale_nonce`. A refused request never retires the current value, so other callers cannot invalidate the operator's next request. One value is current at a time: the operator signs one request, then reads the next value. The value needs no integrity protection; a substituted value only causes a refusal. `GET /v1/status`, `PUT /v1/operator`, `POST /v1/attest` and `POST /v1/secrets` keep their rules in sections 9.1–9.4: the module operator binds the module, attests it and gives it its account credentials through them. The module accepts deployment orders only from the chain (section 22, `TEE_Market.md` D1); there is no `POST /v1/deploy`, and the module answers it `404`.

**Required coverage.** Local tests reject plaintext HTTP and TLS 1.2 on the module port, require the presented key to be the attested `tls_spki_sha256`, and make the client reject a relayed report, a v1 manifest and another module key. Unsigned, foreign-key, altered and replayed requests reach neither the console nor a miner; signed recheck requests keep the existing 409 and 502 results; `POST /v1/deploy` answers `404` and starts nothing. Tests exercise both exits of `TEE_Market.md` D1, ignore a critical change that has not passed and one whose `effective_at` is not later than the module's start, and exercise attestation while a long attempt runs.

### 22.6 Answers of a deployment

**Owner's decisions of 2026-11-08 and 2026-11-12.** Every failure of a deployment yields a machine-readable error code, and the code must reach the contract that initiated the deployment. The module sends every answer, success or failure, through its own wallet to the Nitro verifier contract, signed by the module key in its TEE; that contract checks it and sends it to the seller wallet that placed the order. Delivery is conditional on funded native execution and reconciliation under M D3; no fresh submission solely on silence (`TEE_Market.md` 4.10).

**Answer.** Each resolved attempt has at most one accepted answer; a failure reports its reason and market D4 decides whether another attempt follows. Progress is conditional on D3/D4 reconciliation; an unknown interrupted original may remain pending indefinitely without `restarted`, a replacement attempt or a fresh funded send. On success it carries the DeployCert, `machine_id`, `image_id` and `address`, so restart cleanup can preserve both delivered resources; both IDs are required and nonempty. `address` is the address box of the certified IP and port, distinct from the provider's `machine_id`. Each order's initial attempt or startup recovery waits for active module registration. Once that order is initialized, subsequent retry attempts do not wait for registration to remain active. Each initial answer is sent once; unchanged-answer resends wait for active registration (market D2–D4). On failure it carries the `error.code` of the failure in sections 22–22.4, the step that failed, `machine_id` once the deployment has a console machine and `image_id` once the console named the uploaded release image; an absent ID is empty. Where sections 22–22.4 name an HTTP status and code of a deployment, the answer carries that code. For an undelivered sandbox the module compares the step and code with the preceding failed attempt from finalized answers, also after a restart. It reports a repetition with `repeat_` before the code. The module, seller and buyer handle both that failure and `order_time_exceeded` like a console refusal under D4. It reports `order_time_exceeded` when the current block time minus the funded buyer order event’s block time exceeds the ordered minutes in seconds. The steps, their boundaries and what can remain after each:

- `request`: before the plugin's first console mutation, by the provider and release checks of section 22 or by the plugin's checks of its inputs and of an existing machine that the module's plan names. Nothing was created, except the deleted machines of wrong hosts of the same attempt (section 22.2), and no ID is given.
- `order`: from the plugin's order request until the console reports the ordered machine provisioned, with SEV-SNP and an eligible public IP. The ordered machine can remain; `machine_id` names it once the order's receipt did.
- `upload`: from the ready machine, ordered or an existing one that passed its checks, until the console accepts the upload of the release image. The machine remains with `machine_id`. Before the module starts a miner order on a server that it used before, it reinstalls that server's disk, so the miner of a new order finds no sealed state; a restart of the server without a new order keeps the disk, and the miner restores its state (section 6.1). An uploaded image can remain; `image_id` names it once the upload receipt did.
- `start`: from the accepted upload until the console reports the machine unlocked, running and booted from that image. The machine and the image remain with both IDs; the image can be selected on the machine.
- `certify`: from the started machine until DeployCert, that is the wait for readiness and the checks of sections 22.1 and 22.4. The machine and the image remain with both IDs: the machine runs the image, or, after a mismatch, it is stopped with the confirmation of section 22.2 and the code is `measurement_mismatch`. On the second consecutive wrong host of an undelivered sandbox order (section 22.2) the code is `repeat_policy_rejected`, and the IDs name the last machine and its image, which the attempt stopped and deleted; a failed deletion is in `delete_failures`.
- `stop`: the section 22.2 shutdown after a mismatch or on a wrong host failed or was not confirmed, `provider_error`. The machine, possibly still running, and the image remain with both IDs.

**Leftovers.** The module deletes what a failed attempt will not reuse, so nothing it left stays at the module operator's cost. An attempt that ended with `measurement_mismatch`, or at step `stop` after a failed shutdown, never reuses its machine: the module deletes it and orders a new one. A machine still due for deletion, such as a wrong-host machine whose deletion failed (section 22.2), is not reused, with two limits after a restart, where the module knows a debt only from the `failed_ids` of an answer (`TEE_Market.md` V10): a debt beyond the 16 that an answer lists, and a wrong-host machine whose deletion failed in an attempt that stopped before its answer, can be taken as a resource of the interrupted attempt. Its certification then refuses a wrong host again, so either limit costs a machine, never a certificate. Wrong-host machines are deleted within their attempt, with their images, and their failed deletions enter that attempt's `delete_failures`. Otherwise it first chooses whether to reuse the machine that attempt named, or, if its purchase had no answer, a machine that the list shows with the label of the order, by checking it through the console without mutation. If accepted, the next attempt deploys onto that machine as onto an existing machine of the module operator's account (section 22, the plan `{"server_id":…}`); otherwise it orders a new machine. After the failed attempt's answer is sent and before the next attempt starts, the module deletes the machines of that order it will not reuse, including a machine the console refused, and the old images that order left, including those on the reused machine. It does not wait for the next upload to delete the old images. It preserves the reused machine and never deletes another order's resources. The order's label and the console IDs establish which resources belong to it (restart rule below).

**Deletion result.** The module reports a bounded list of this order's failed or unconfirmed deletions in the next attempt's signed answer, so cleanup failures are visible without making the answer unbounded. It uses the captured console session and the exact resource ID; deletion succeeds only when console inspection confirms that resource absent, including when it was already absent. A refused or unconfirmed deletion remains due for retry before each later attempt until confirmed; it does not prevent the next deployment attempt. A successful deployment does not cancel outstanding deletions, and their retries continue without deleting the delivered machine or its image or issuing another deployment answer. They are repeated by section 22.7, including after success. After a restart the module recovers deletions of open orders from their labelled resources and authenticated `deploy.result` summaries. For an order with a success answer, the module finds all resources with that order's label and deletes every machine and image except every delivered resource whose exact ID hashes to any authenticated success summary's `machine_id_sha256` or `image_id_sha256` for that resource kind. This recovers outstanding deletions even when the bounded `delete_failures` list omitted them; failed or unconfirmed deletions remain due for retry.

**Signed bytes.** The module signs the deployment result and its listed deletion failures together, so neither can be changed independently of the answer. The answer has its own domain:

```
answer = "TDA1"              4
       ‖ module_pubkey       32   the module's sign key
       ‖ module_release_id   32
       ‖ wallet              64   the ordering wallet's address, for a recheck answer that of the order that delivered the machine: dapp_id ‖ account_id
       ‖ u64be(order)        8    the order number (TEE_Market.md R2), 0 for a recheck answer
       ‖ u32be(attempt)      4    1 for the first attempt of the order, then 2, 3, …
       ‖ u8(delete_failures_count)  1    0 to 16
       ‖ delete_failures     that many entries, each in the form below
       ‖ u8(kind)            1    0 success, 1 failure
       ‖ body
success body = DeployCert v1 signed data (156) ‖ DeployCert sig (64)
             ‖ u8(len) ‖ machine_id ‖ u8(len) ‖ address ‖ u8(len) ‖ image_id
failure body = code (32, ASCII, padded with zeros)
             ‖ u8(step)            0 request, 1 order, 2 upload, 3 start, 4 certify, 5 stop
             ‖ u8(len) ‖ machine_id ‖ u8(len) ‖ image_id
delete failure = u8(resource)       0 machine, 1 image
               ‖ u8(len) ‖ resource_id
answer_sig = Ed25519(sign, SHA-256(answer))
```

`machine_id`, `image_id` and `resource_id` are UTF-8 of at most 255 bytes; an absent deployment ID has length 0. `address` is the address box of the server for the ordering wallet. `delete_failures` lists at most 16 outstanding failed or unconfirmed deletions of this order at the time of the answer, oldest first, on success as well as failure, with no empty or duplicate resource entries; the count is zero when none remain. Any excess entries remain due for retry even though this bounded answer omits them; a count above 16 is malformed. After a restart following success, label discovery recovers omitted deletions while the success body's required `machine_id` and `image_id` protect the delivered resources. The module sends `deploy_answer{answer, answer_sig}` through its standard wallet to the Nitro verifier contract (`TEE_Market.md` D2); the module's wallet adds the module's registration (W4), and that contract checks the sender, the registration and the signature, emits the bounded `deploy.result` summary below and sends the full answer and signature in `deploy.order.success` or `deploy.order.failure` to the wallet (V12), which accepts it only from the Nitro verifier contract (W6); a recheck answer has `order` 0 and as `image_id` the image the console reports booted.

**Address box.** 66 bytes, `enc ‖ ciphertext`: the server's address encrypted with the HPKE suite of section 10.11, fresh encapsulation and empty AAD. The plain text is 18 bytes: the public IP as 16 bytes, an IPv4 address in its IPv4-mapped IPv6 form, and the port as u16 big-endian. The recipient key is the X25519 key of the reader's Ed25519 key: the public key by the map of RFC 7748 section 4.1, the secret key as the scalar of RFC 8032 section 5.1.5. In an answer the reader is the wallet that placed the order and `info = "tee-market/v1/address" ‖ 0x00 ‖ wallet address` (64 raw bytes). The module takes the wallet's key from the signer of that wallet's native Init, or `ordering_pubkey` of a daughter order, and uses it only if the K1 address of the key is that wallet; otherwise `address` has length 0. A recheck makes a new box for the same wallet.

**Event summary.** `deploy.result` contains `order` u64, `wallet` bytes64, `operator` bytes32 (the module operator's account id), `attempt` u64 in 1..=4294967295, `kind` u64 (0 success, 1 failure), `step` u64 (the failure step above, or 4 on success), `code` bytes32 (the zero-padded ASCII failure code, or zeros on success), `machine_id_sha256` bytes32, `image_id_sha256` bytes32, `answer_sha256` bytes32 and `failed_ids`, 4 bytes for each `delete_failures` entry in answer order: the first 4 bytes of SHA-256(`kind ‖ 0x00 ‖ id`), `kind` being the ASCII `machine` or `image` and `id` the exact UTF-8 ID. Resource references are SHA-256 of the exact UTF-8 IDs; an absent ID uses SHA-256 of empty bytes. `answer_sha256` is SHA-256 of the exact signed TDA1 answer, without its signature. With its topic, event name and field names the summary is 426 bytes plus 4 per deletion failure, at most 490 bytes for 16, within the event limit of market §3.1 for every ID length. It carries no DeployCert, raw IDs, full deletion list, answer or signature. The verifier still checks the full answer, binding and signature before emitting it; the ordering wallet receives that full checked answer and signature unchanged. On success the verifier additionally emits `deploy.success` with `order` u64, `wallet` bytes64, `operator` bytes32 and `address`, the address box of the answer. With the verifier's bytes64 address topic, 14-byte event name and 26 field-name bytes, this event uses `64 + 14 + 26 + 8 + 64 + 32 + 66 = 274` aggregate bytes. The contract does not look into the box. The seller's client reads it from the fixed Nitro verifier address for its module operator, order and wallet (market P2). If it cannot open that address, as for a machine delivered before the address was encrypted, it reads the next event of a recheck, with `order` 0, for the same module operator and wallet. The wallet keeps the machine of a success and emits `tee.machine` (W6).

Under M G11/D3 the deployment worker associates every native submission/refusal with its original wallet, destination, nonce and exact signed answer. A proved downstream refusal after an accepted answer uses only the permitted original-effect reconciliation/relay. The module trusts summaries only from its fixed Nitro verifier address with its module operator and for the order and ordering wallet it follows, and for each recheck answer it sent. A pending answer is acknowledged only by a summary with its order, wallet, module operator, attempt and exact `answer_sha256`; a recheck answer's summary has `order` 0, the wallet it was sent to, its module operator, `attempt` 1 and that exact `answer_sha256`. A recheck answer is sent once, and a module restart drops a pending one (`TEE_Market.md` D2). Recovery reads attempt numbers, success or failure, steps, codes and resource references from these summaries; it does not recover signed answers from events. It resolves references by hashing IDs returned by existing authenticated order-label discovery, preserves all delivered resources named by any authenticated success summary through those hashes, and retries cleanup of all other labelled resources, including omitted deletion debt. Provider resource IDs in signed answers retain their 255-byte bounds. The success address is the address box of the certified IP and port.

**Restart.** First reconcile original native submissions/results and downstream W6 under M D3, including exact module/order/attempt/digest. An unknown prior submission prevents a new answer/attempt; recover it under M D3 from the events of the earlier module wallet: `tee.wallet.sent` names the method and the body digest, `tee.call.failed` of the same nonce a refusal, and `deploy.answer` or `deploy.answer_v2` the accepted answer with that digest, retaining original identity wherever native history cannot yet resolve it. The module answers an open order with restarted only after reconciling prior native submissions and all possible old ingress under D3, so no additional module disk journal is required. It drains nothing on SIGTERM (section 22). After restart it checks open orders (`TEE_Market.md` D1, D3) for labelled resources whose ID hashes are not named by their prior `deploy.result` resource references; those establish the interrupted attempt's resources. A labelled resource that a prior `deploy.result` names in `failed_ids` is a deletion debt (Deletion result), never a resource of the interrupted attempt. Once the original is reconciled under D3, it answers with code `restarted` at the last step it can establish from the console, then continues with the next attempt subject to D4. The interrupted attempt number is one more than the highest answered attempt number in that order's `deploy.result` events, or 1 if none; repeated delivery of an answer does not increment it. During startup recovery, if no labelled resource establishes an unanswered attempt, the restart answer is `restarted` at step `request` with empty `machine_id` and `image_id`. No extra persistent resource inventory is required: after resolving prior native submissions, an interrupted attempt with no such resource cannot be distinguished from an open order not yet started, and both follow this request-step rule. This fallback applies to open orders recovered at startup, not to newly queued orders during uninterrupted operation. An order with a success result receives no new deployment answer except the answer again of M D3 to a wallet that could not pay its storage rent; already answered attempts are not answered again.

Success-event tests require the ordering wallet, order, module operator and the unchanged address box of the answer, the 274-byte size, and that the ordering wallet's key opens the box to the certified IP and port and another key does not. Summary tests require all eleven fields, the 426-byte aggregate without deletion failures and the 490-byte aggregate with 16, for success and failure, including 255-byte IDs; `failed_ids` from an independent SHA-256 of each entry; SHA-256 of empty IDs; unchanged full answer and signature delivery to the ordering wallet; exact pending-answer digest acknowledgement; rejection of summaries from another emitter; and restart cleanup that resolves hashes through labelled discovery while preserving the delivered pair.

**Order label.** The module binds resource labels to the order contract's address, so another contract's order with the same number cannot cause reuse or deletion of a delivered machine. The plugin labels every ordered machine and uploaded image with lowercase hex of `SHA-256("tee-deploy/v1/order" ‖ 0x00 ‖ order_contract ‖ u64be(order))`, where `order_contract` is the 64-byte address (`dapp_id ‖ account_id`) of its module operator's order contract, which the module computes from its owner binding and the K1 inputs fixed in its image. It finds them by that label in the module operator's account. For an existing machine of the plan or an earlier attempt, the machine is that one. The recoverable step is `upload` with `machine_id` for a machine and no image of this attempt, or `start` with both IDs for a machine and an image. A panic of a deployment task answers `internal` at the step and with the IDs known to that task, including `request` without IDs before any console mutation.

**Plugin interface.** The console plugin exposes exact-resource deletion and discovery, so the module can remove failed attempts' resources using the same authenticated account. `ConsolePlugin::deploy` reports a failure as `DeployFailure`: the `DeployStep` it reached, which is one of the first four steps above, and the IDs it obtained from the authenticated console. A successful `deploy` names the started image in `Machine.image_id`. For the restart rule and deletions, `deploy` takes the order's label, and `find(net, session, label)` returns all machine IDs and image IDs that carry it. `delete_machine(net, session, machine_id)` and `delete_image(net, session, image_id)` return `Result<(), PluginError>` and confirm absence of that exact resource through the console; an accepted delete request alone is not confirmation. `delete_image` sends no delete for an image that the console reports in use by a machine or lists more than once, and fails, so a deletion never breaks a running machine. They use the pinned console origins and captured session, never a caller-supplied account or resource. The release plugin implements these operations.

**Required coverage.** Local tests cover deployment answers and deletion of failed attempts' resources, so retrying a paid order cannot silently leave resources at the module operator's cost. They show the step `request` without IDs for refusals before any console mutation, including a refused existing machine; `order` with the ordered machine once its receipt named it; `upload` with the machine and, once the receipt named it, the image; `start` and `certify` with both IDs; the confirmed (`measurement_mismatch`) and the failed (`provider_error`, `stop`) shutdowns of section 22.2 with both IDs; the replacement of wrong-host machines within one attempt, their deletion with listed failures, and market D4 at `certify` on a second consecutive wrong host of a sandbox order; after a restart, a labelled resource named by an earlier answer's `failed_ids` is deleted and never answered or reused, also when a later answer names another machine and after a second restart; unchanged codes. They also show: a deployment starts only from an open `deploy.order` event of its module operator's order contract, not from another operator's, and not from an order that already has a success `deploy.result` event of the same operator; when market D4 permits another attempt it starts after the growing pause with the next attempt number, on the machine the failed attempt named, and on a new machine when there is none, the console refuses it, it is due for deletion, the attempt ended with `measurement_mismatch` or a shutdown failed; a miner order stays open until success; `POST /v1/deploy` answers `404`; the exact answer bytes and signature for success, including its nonempty `image_id`, and for each step, as fixed vectors; the answer is sent through the module's wallet to the Nitro verifier contract and reconciled from its actual native outcome under M D3; loss of result, restart and delayed W6 never authorize a fresh submission without proof of non-execution or retryable refusal; that contract refuses an answer from a sender other than the module key's wallet (`unauthorized`) and one with a registration of another `nitro_epoch` or release, another module key, wallet or order in its bytes, a bad signature or the certificate of an all-zero `CHIP_ID` (`bad_answer`), and sends the checked answer to the wallet that placed the order; the seller wallet refuses `deploy.order.success` and `deploy.order.failure` from any other sender (`unauthorized`); after a SIGTERM at each step, the restarted module answers with `restarted` and its step and IDs only when D3 reconciliation permits it, including `request` and empty IDs when no labelled resource establishes an unanswered attempt, recovers any unresolved submission identity before a new answer and sends none for completed orders or already answered attempts; a panic answers `internal` by the same rule.

Deletion tests verify bounded cleanup reporting and exact-resource deletion, so an answer stays deliverable and cleanup preserves the delivered machine. After the failure answer and before the next attempt the module deletes each labelled machine it will not reuse, a refused one among them, and each old labelled image on the reused machine, never an unlabelled machine; at most the 16 oldest failed or unconfirmed deletions of this order appear in the next answer's signed `delete_failures`, including in a success answer; all outstanding deletions are retried until confirmed even after success while the process remains running, and restart label discovery also recovers deletions omitted from a success answer; already absent resources count as deleted only after console confirmation; accepted delete requests without that confirmation remain failures; deletion uses the exact ID, pinned origins and captured session despite concurrent credential replacement; a restart of a successful order finds all labelled machines and images and deletes every one except the success answer's delivered `machine_id` and `image_id`, including resources omitted from `delete_failures`; deletion precedes any upload of the next attempt; the reused machine, the delivered machine and its image and other orders' resources are preserved; the section 22.2 shutdown itself still deletes nothing and its failure is never replaced by a deletion result. They include old images on discarded machines, more than 16 deletion failures with oldest-first truncation and a one-byte count, rejection of a count above 16, distinct labels for equal order numbers at different order contract addresses, an empty failure list, and rejection of altered deletion entries in the signed answer.

### 22.7 The end of a console request

Market D4 ends attempts on an undelivered sandbox order even when the console gives no answer for longer than the ordered time since payment. The console took a request, refused it or did not answer. Elapsed time never decides what a console request did. A request stays open until its answer or the break of its connection. At the pause the module reads the state beside it: when the effect is there, the module drops the request and goes on; when it is not, the request stays open and the module reads on, one read after another. Nothing that changes the machine is sent again while its first request is undecided. The guest is asked the same way while the module inspects its machine. The pause between two questions paces them and decides nothing: it grows by one second at each pause (1 s, 2 s, 3 s and so on), or lasts as long as the console's `Retry-After` if that is longer.

| Request | Its effect | Accepted (2xx) | Refused | No answer, a broken one, 408, 429 or 5xx |
|---|---|---|---|---|
| Reinstallation | the machine is unlocked and its `startup_script` holds the exact bytes of this order; without a script, the lock came and went | inspect until the effect shows; a machine unlocked again without it fails the attempt | see below | inspect; the effect is there: go on; the machine is unlocked without it: send again |
| Image upload | the complete list shows the image with the order's label and digest | use the image of the answer | no place: delete the images of ended orders, send again | read the list; the image is there: use it; not there: send again; the list shows two: use one, delete the other |
| Measured Boot selection | the machine is unlocked, running and booted from the image | inspect until the effect shows; a machine unlocked and off, or on another image, fails the attempt at once | see below | as for a reinstallation |
| Stop | the running state is false | inspect until the effect shows | see below | as for a reinstallation |
| Detachment | the machine names no selected image | inspect until the effect shows | see below | as for a reinstallation |
| Image deletion | the complete list does not show the image | read the list until the effect shows | in use: detach first, send again; not found: read the list | read the list; still there: send again |
| Machine order | the list shows a new machine with the order's label | inspect until it is active and unlocked with its address | the attempt fails | read the list; the machine is there: use it; not there: for a miner the attempt fails, for a sandbox there is no failed attempt, and in either case the module reads the list and the status of the machine again before it orders: the machine is there: use it; not there: order |
| Inspection or list | the answer | use it | the attempt fails | ask again |

A refusal because the machine is locked or busy is no failure: the module asks until the machine is unlocked and sends the request again. Any other refusal (not found, another identity, not allowed) ends the attempt with the console's HTTP status as its reason; `TEE_Market.md` D4 says whether another attempt follows. A console that keeps the machine locked or does not answer is asked on; the operator's status names what the order waits for.

An order that failed, was closed or expired holds its machine only until the module has detached and stopped it, deleted the order's images that the complete list shows, and read the list once more. An image with the label of an ended order that a later list shows is deleted then, also after a restart.

## 23. Cryptographic inventory and post-quantum migration boundary

**Owner direction (2026-12-05).** Acki Nacki is migrating its native cryptography. Identify every separate cryptographic dependency of this market, Miner, deployment module and Sandbox so the corresponding PQ replacements can be selected together with AVM. This section inventories the current protocol, not an approved replacement suite or a claim that the current system is quantum resistant. It does not change any current signature, key, digest, wire format, trust root or release admission.

Sources: operating text at `0b029099`; native contracts #32 `3a7be3a1`; program #159 `743a295b`; Sandbox #162 `fd237edc`. Named source paths below were inspected on the Sandbox draft where present. These are draft source observations, not end-to-end cryptographic qualification. The scope is the new TEE market/compute stack, not a complete audit of legacy dexdo-cli/private-note contracts, the bridge, or arbitrary customer-installed software.

### 23.1 Native Acki Nacki dependencies (migrate with the native protocol)

| Dependency | Current use | Migration boundary |
|---|---|---|
| Native external transaction signatures, account owner keys, wallet/SDK ingress | M W1, K1, W3–W7; seller, buyer, operator, multisig, Sandbox service/order and dedicated inference/ordering wallets. Present market wallet identities include raw 32-byte Ed25519 public keys. | Follow native AVM account, signature and SDK rules; separately reconcile application records embedding those keys or addresses. Native authenticated internal sender/callback identity is not a separate user signature scheme. |
| Native events | Native message and event formats of the AVM SDK. Readers take events as the Block Manager serves them (`TEE_Market.md` 3.1) and check no block signature. | Update the record formats with the Acki Nacki AVM migration. |
| Native address and code identity | K1 BLAKE3 account/package/selection/init-data derivation and full 64-byte addresses, VM-authenticated internal calls and native hash precompiles. | Preserve native rules and committed identities. Recompute new addresses only where native/package identity changes require it; do not silently reinterpret historical accounts. |

### 23.2 Application-controlled asymmetric cryptography

The following operations are **not** made PQ by replacing the chain's transaction signature. The contracts may call AVM's Ed25519 verification precompile, but its caller still specifies Ed25519 and the exact message and encoding. Use the selected common Acki Nacki PQ signature implementation where appropriate, not a second independently designed signature protocol.

| Current primitive | Actual operation and normative source | PQ migration surface |
|---|---|---|
| Strict Ed25519; signatures usually over domain-separated SHA-256 digests | Miner `sign` and operator binding keys: mutually signed owner binding, signed HPKE secrets and monotonic seq (T §§5, 9.2, 9.4); signed receipts and purchase reports, TMU5 success/probe/refusal certificates (T §12, M G4/S2–S4); ordinary and protected G10 offers (T §10.10, M G10, X6); signed encrypted handover endpoint (T §10.11). | Core, seller/client, offline verification, manifest and attestation binding, verifier/registration, Book/Stream/Wallet/W4; do not retain classical-only spend/certification authority in a PQ release. |
| Strict Ed25519 | Per-deal buyer key and G2 request signature (same for each request of one deal, **not** a body signature); TLS client authentication with the same key at the buyer endpoint, which admits a connection and gives no authority (M P9); X6 `Tee-Evidence-Sig` binds method/path, body hash, SPKI, deal and actual TLS exporter for qualification/receipt/acknowledgement. M C2/C8/C9 and X6. | Buyer and seller transports, one-time key generation, stored deal terms and protected evidence; retain correct request/route semantics and replay boundaries. |
| Strict Ed25519 | Nitro deployment module signing key, owner-signed one-use recheck, TDC1 DeployCert, TDA1 deployment answer and Sandbox module TDA2/daughter placement certification; T §22, M V12/W6, Sandbox §3, S4/S8 and X3/X14. | Module/operator API, deployment/ordering clients, native verifier, order/wallet contracts and actual event formats. |
| Strict Ed25519 | Sandbox customer `access_key` for signed Access challenge (Interfaces §4.3); the customer's `access_key`, the parent's key and the module's `sign` key for TLS client authentication at the daughter, which admits a connection and gives no authority (Interfaces §4); separate assignment/co-signing key, parent miner signatures and SBC3 LEASE_DELIVERED certificate; daughter `accounting_pubkey` signs CoveredOrder (X7) and Rekey (X12); parent RekeyAuthorization and measured release/assignment bindings (S4). | SDK, parent, daughter supervisor, records, native Order/Book and evidence readers. Separate owner, native payer, workload user, accounting and transport authorities; do not merge keys to simplify migration. |
| HPKE RFC 9180 base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 | Operator -> attested Miner/module `kem` for provider and tool secrets, wallet keys/config (T §9.4); source Miner -> target attested KEM for state handoff (T §6.2, transfer of signing authority); Miner -> buyer `buyer_box_pubkey` for encrypted endpoint (T §10.11, M C2/C9); address boxes: module -> ordering wallet key and Sandbox daughter -> customer `access_key`, each as its X25519 key (T §22.6, Sandbox Interfaces §2); Sandbox dedicated inference-wallet seed recovery capsule -> customer `recovery_key` (Sandbox §5, Interfaces §4.3). Fresh encapsulation, exact existing info/AAD and signature scopes. | Replace the vulnerable KEM with an approved PQ or hybrid construction (e.g. ML-KEM family; exact protocol/profile TBD); review KDF/AEAD separately. All these uses need migration, not merely the TLS layer. Current 32-byte encapsulation, 32-byte keys and 80-byte recovery capsule are classical-suite sizes, not generic limits. Recorded ciphertext encrypted to classical static keys may later be decrypted; past secrets and historical exported seeds are not retroactively protected. |
| ECDSA P-256/SHA-256 (ES256), X.509, TLS 1.3 | Separate Miner/operator TLS key, seller buyer-facing TLS identity, daughter supervisor HTTPS identity and SPKI bindings; T §§5, 8.1, 15, 22.1, M P9/C3, Sandbox Interfaces §§2–4. In-process TLS keys and exact attested peer identity; attested SPKI pinning where specified. | Replace key exchange **and** authentication/signature as separate requirements. Review TLS library/provider, peer support, certificate and SPKI representation, full handshakes, resumption and channel binding; no classical fallback for a connection advertised as PQ. |
| TLS 1.3 ECDHE and negotiated symmetric record protection | Current first-party transports select rustls 0.23.46/ring 0.17.14 (Cargo.lock; Miner tls.rs, seller daughter_tls.rs, supervisor serve.rs); the selected ring provider is classical, no PQ KEM in these paths. TLS 1.3 default classical groups X25519, P-256, P-384 and record suites AES-GCM/ChaCha20-Poly1305 with SHA-256/SHA-384 HKDF. Exact negotiated group/suite is connection-dependent, not a separate fixed application format. | Standard interoperable PQ/hybrid TLS KEM, then appropriate authentication; measure on actual client/server pairs. Review TLS exporter X6. Provider HTTP clients and native node/BM network TLS have their own peer capability. |

Source anchors: `crates/tee-miner/src/{crypto,tls,seal}.rs`, `crates/tee-seller-client/src/operator.rs`, `crates/tee-seller/src/{transport,daughter_tls}.rs`, `contracts/common/src/crypto.rs`, `crates/sandbox-records/src/{crypto,records,sbc3}.rs`, `crates/sandbox-supervisor/src/{lease,serve}.rs`, `crates/sandbox-client/src/session.rs`, `crates/tee-miner-verifier/src/{binding,daughter}.rs`. On-chain application verification uses explicit strict Ed25519 through `avm_contract_sdk::crypto::ed25519_verify`; native and test implementations use ed25519-dalek. The unused daughter X25519 pair has been removed in #162 c8783c86; it is not a migration target. The remaining wallet recovery capsule is a separate actual cryptographic path.

### 23.3 Hashes, symmetric crypto, entropy and custody

| Primitive | Current use | Migration decision |
|---|---|---|
| SHA-256 | G1 request context, exact model/endpoint digests, signed preimages and JCS record hashes H, TLS SPKI and evidence/key-manifest commitments, release/artifact/resource digests, deployment labels and receipt matching; Sandbox daughter REPORT_DATA uses its domain/stage/challenge/record hash and defined zero padding (SBC3); K1 separately uses native BLAKE3. | Not broken by Shor. Retain or revise digest widths only after selecting security target and checking collision/preimage and prehash requirements of PQ signatures. Existing truncated 4-byte deletion resource hints are not authentication or unique cryptographic identities (T §22.6). |
| SHA-512 | Miner REPORT_DATA = SHA-512(domain, nonce, manifest SHA-256), 64-byte field (§7.1); binding.rs. | Review digest strength and fixed hardware field sizes; authenticate the complete PQ manifest by commitment rather than assuming a PQ public key fits in REPORT_DATA. |
| SHA-384 | Hardware attestation/measurements/certificate and collateral hashing; Nitro ES384 and SNP report/issuer verification (T §20, verifier snp.rs/nitro.rs). Also TLS suite-dependent hashing. | Symmetric hash security review; external measurement/attestation encodings remain vendor-defined. |
| BLAKE3-256 | Native K1 and code/account identity, application digest comparisons and existing protocol commitments, including mamaboard draw (B §4). | Native-compatible hashing; no replacement solely because of ECC migration. |
| HKDF-SHA256, HMAC-SHA256, suite HKDF/HMAC | HPKE KDF, TLS key schedule; vendor management request signatures where required (T §11.4, Providers §2.2); S3 vendor authentication where used. | Review key size/security target; these are not ECC. No new custom KDF or vendor signing format. Provider catalogue describes possible integrations, not all implemented adapters. |
| ChaCha20-Poly1305 | HPKE AEAD with 256-bit key; TLS if negotiated. | Can retain subject to security-strength review; replacing X25519 is separate. |
| XChaCha20-Poly1305 | SNP raw sealed state TMSTATE1: 32-byte hardware-derived key, 24-byte random nonce, 16-byte tag, first 44 bytes AAD; two slots, no TDX sealing (T §6.1). AMD SNP_GET_DERIVED_KEY and firmware custody are external dependencies. | Review hardware KDF/key availability, state compatibility and nonce lifecycle. No ECC dependency in this AEAD; PQ signatures do not resolve host rollback or old-copy handoff limitations. |
| AES-GCM / ChaCha20-Poly1305 | Standard TLS negotiated suites; provider-dependent encrypted transports (Providers §6). | Review actual negotiated key sizes and security target; not a new asymmetric replacement. |
| Cryptographic RNG | OsRng/CSPRNG, independent private keys, challenges, fresh encapsulation, request identifiers, lease nonce and 32-byte opaque Sandbox access token; token scoped to verified actual connection/lease authority. | Preserve cryptographic entropy, nonce uniqueness, replay guards and key erasure; no signature replacement for a random token. |
| Sandbox workspace protection | Guest-private RAM or fresh guest-held per-lease encrypted backing, temporary files/swap and key destruction (Sandbox §1, S6/X14). S3 export is customer-side and optional encryption uses customer-selected software (X8). | The current canon does not prescribe an algorithm for optional encrypted backing or customer-side export encryption. Inventory actual selected backing implementation/algorithm before qualification; do not claim a specific cipher or PQ protection for an unspecified storage path. |

### 23.4 External trust dependencies (cannot be replaced unilaterally)

| Boundary | Present mechanism and evidence | What remains for PQ |
|---|---|---|
| AMD SEV-SNP | ECDSA P-384/SHA-384 hardware report with VCEK or VLEK; AMD ARK/ASK or ASVK chain and CRLs. The shared snp.rs verifies RSA-PSS/SHA-384 issuer signatures/CRLs and P-384 report signatures. Firmware measurement and derived sealing-key service. | Vendor-provided evidence, roots and hardware support; PQ software signatures cannot make a forgeable hardware quote trustworthy. |
| Intel TDX/DCAP | ECDSA P-256 quote attestation, Intel PCK chain and signed QE Identity/TCB Info/CRL collateral, RTMR/measurement evidence; pinned dcap-qvl 0.7.0 in tdx.rs. | Intel quote/collateral and trust-root upgrade; confirm full transitive certificate/signature profile against actual vendor fixtures. |
| AWS Nitro deployment module | COSE_Sign1 ES384, ECDSA P-384/SHA-384 signature and X.509 P-384 chain, PCR0 measurement, nonce and public_key/manifest binding (T §20.2; nitro.rs). Not a Nitro daughter profile. | AWS attestation service and roots; a new software key bound into a classical attestation alone is insufficient. |
| Upstream inference, hosting console, Block Manager/node, KDS and S3 | Ordinary authenticated HTTPS/PKI, bearer credentials and provider-specific OAuth/HMAC as applicable. X6 protected inference additionally requires the actual measured upstream evidence profile, live TLS/attestation binding and provider receipt scheme. | Record and qualify each actual external peer/profile, KEM, server authentication, evidence/receipt signature, dependencies and downgrade behavior. No global assurance from a TLS label, account key, or PQ capability in a vendor SDK. User-selected workload/provider auth is not native Miner signing authority. |
| Provider catalogue examples (not a release qualification) | Providers §6 lists Tinfoil X25519 HPKE/EHBP, RedPill Ed25519, NEAR ECDSA/Ed25519, NanoGPT ECDSA, Chutes ML-KEM-768/HKDF/ChaCha20-Poly1305, Nillion secp256k1, Privatemode hybrid X25519MLKEM768/AES-GCM, OpenGradient RSA-PSS, io.net ECDSA; optional GPU/TPM/Sigstore/other external appraisal chains. | Review only actually supported measured adapters as part of the corresponding X6 qualification; retain the external requirements and distinguish PQ key establishment from classical attestation/receipts. No provider admission or support assertion is added by listing examples. |

### 23.5 Required migration work and acceptance

1. Select the common PQ signature family and parameters with Acki Nacki, taking account of AVM verification FUEL, code/state limits, off-chain performance and signature sizes. Select KEM and interoperable TLS profiles separately. NIST [ML-KEM (FIPS 203)](https://csrc.nist.gov/pubs/fips/203/final), [ML-DSA (FIPS 204)](https://csrc.nist.gov/pubs/fips/204/final) and [SLH-DSA (FIPS 205)](https://csrc.nist.gov/pubs/fips/205/final) are reference standards, not selected algorithms. Do not assume the native consensus aggregate signature replacement is the same construction used for individual signatures.
2. Enumerate concrete signer/verifier, key generation/import/export, certificate and encryption call sites for all production and historical compatibility paths in the exact joined tree. Review each pinned transitive dependency, negotiated TLS transcript, external hardware/profile and stored ciphertext; the current source inventory is not a completed transitive audit. Keep application auth SDK aligned to native account authority rather than introduce new classical signature dependencies.
3. Produce compatible, versioned native package/ABI and measured release transitions. Recheck all embedded public keys, sig fields, W3/W4 registration, TMU5/SBC3/TDC1/TDA1/TDA2, G10, S1 Init, K1/package vector, recovery capsules, owner/Access/Assignment/Rekey and protected evidence records, bounded parser/state/memory, FUEL, fees and actual transport maxima. In particular X12.1's 308-byte carrier, SBC3 187 bytes, deploy.success's 274-byte size and native 500-byte event cap cannot simply accommodate a much larger signature; reuse authenticated original inputs/compact commitments where permitted, not a new evidence registry. Select exact formats before changing implementations.
4. Preserve historical proof interpretation and original financial obligations without authorizing new work or key recovery with retired vulnerable authority. Define rekey/retirement and rotation of old provider secrets and native wallet recovery seeds. Address harvest-now-decrypt-later risks for HPKE and TLS separately from signature forgery, including customer-to-Sandbox secret transport, BYOP/subscription credentials, all enclave-managed secret import/export/recovery paths and storage/sealing keys. Use existing standard implementations and the common AVM migration; keep adequate 256-bit symmetric encryption. Do not introduce a separate cryptographic or secret service. Verify actual new measurement/release and live key binding. Do not claim retroactive security for captured ciphertext or historical signatures.
5. Qualification must prove both peers select the approved KEM/authentication without downgrade, verify valid/wrong-domain/wrong-key/replayed/truncated inputs, old/new chain and account authority, settlement/close/recovery of original obligations and correct TEE profile. Test sizes/performance on real hardware. A fully PQ claim is unavailable while necessary classical vendor attestation or external authentication still admits forgery; state the precise remaining trust boundary. No new proof system, protocol, registry or algorithms are authorized by this inventory alone.


## Sources

[1] [dstack Guest Agent API v1](https://github.com/Dstack-TEE/dstack/blob/next/docs/guest-api-v1.md) — `Attest`, `VersionedAttestation`, the internal and external interfaces.

[2] [dstack Guest Agent API access control](https://github.com/Dstack-TEE/dstack/blob/next/docs/guest-api-auth.md) — the scopes of port 8090, trust inside the CVM, the measured `public_*` switches.

[3] [dstack `AppCompose` and `Requirements`](https://github.com/Dstack-TEE/dstack/blob/next/dstack/dstack-types/src/lib.rs) — the fields of `app-compose.json`, `key_provider`, `ephemeral_data_disk`.

[4] [dstack Normalized App Compose](https://github.com/Dstack-TEE/dstack/blob/next/docs/normalized-app-compose.md) — JSON normalization for `compose_hash`.

[5] [dstack-verifier](https://github.com/Dstack-TEE/dstack/blob/next/dstack/verifier/README.md) — `POST /verify`, the result fields.

[6] [dstack Rust SDK, `DstackClientV1`](https://github.com/Dstack-TEE/dstack/blob/next/sdk/rust/src/dstack_client_v1.rs) — `attest`, socket selection.

[7] [dstack-util: keys without a provider and the ephemeral disk](https://github.com/Dstack-TEE/dstack/blob/next/dstack/dstack-util/src/system_setup.rs).

[12] [RFC 9180, HPKE](https://www.rfc-editor.org/rfc/rfc9180).

[13] [RFC 8032, EdDSA](https://www.rfc-editor.org/rfc/rfc8032).

[14] [RFC 7396, JSON Merge Patch](https://www.rfc-editor.org/rfc/rfc7396).

[15] [WHATWG, Server-sent events](https://html.spec.whatwg.org/multipage/server-sent-events.html).

[20] reqwest 0.12: [`ClientBuilder::tls_info`](https://docs.rs/reqwest/0.12/reqwest/struct.ClientBuilder.html#method.tls_info) — «Add TLS information as `TlsInfo` extension to responses»; [`TlsInfo::peer_certificate`](https://docs.rs/reqwest/0.12/reqwest/tls/struct.TlsInfo.html) — «Get the DER encoded leaf certificate of the peer».

[21] [virtee/sev, `firmware::guest::Firmware`](https://docs.rs/sev/latest/sev/firmware/guest/struct.Firmware.html) — `get_report` through `/dev/sev-guest`, `report_data` and VMPL.

[22] [VPSBG: How to Rebuild the OVMF Firmware Used for VPSBG Measured Boot](https://docs.vpsbg.eu/how-to-rebuild-the-ovmf-firmware-used-for-vpsbg-measured-boot) — the UKI as `-kernel` with `kernel-hashes=on`, the separate firmware `OVMF_SEV_MEASUREDBOOT_4M.fd`, the dependence of the measurement on the number of vCPUs.

[23] [vpsbg/ovmf-measured-boot](https://github.com/vpsbg/ovmf-measured-boot) — the firmware (SHA-256 `e4ac90be71f3b455922ebc7106c5630536bf67027de585e34319b0a42fcd716e`), AMDESE/ovmf `fbe0805b`, `AmdSevX64.dsc`, `build.sh`.

[24] [virtee/sev-snp-measure](https://github.com/virtee/sev-snp-measure) — computing the SEV-SNP launch measurement from OVMF, the kernel, the initrd, the command line and the VMSA.

[25] [systemd `ukify`](https://www.freedesktop.org/software/systemd/man/latest/ukify.html) — building a UKI from the kernel, the initrd and the command line.

[28] [AWS: AMD SEV-SNP for Amazon EC2 instances](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html) — the report is signed with the VCEK on Dedicated Hosts and the VLEK on shared tenancy, AMD certificates.

[29] [google/go-sev-guest, `kds/kds.go`](https://github.com/google/go-sev-guest/blob/main/kds/kds.go) — `OidCspID = 1.3.6.1.4.1.3704.1.5`: the `CSP_ID` extension of the VLEK certificate instead of `HWID`; the KDS path `/vlek/v1/`.

[30] [AWS: What is Nitro Enclaves](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html) — enclave isolation, the table of supported instance types (the T family is absent, `.large` on Intel/AMD and `.medium` on Graviton are excluded), debug mode with zero PCRs; [Nitro Enclaves CLI](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave-cli-install.html) — allocating vCPUs and memory to the enclave.

[32] [AMD, SEV Secure Nested Paging Firmware ABI Specification 56860, rev. 1.58](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf) — §2.3: a VCEK only for a `TCB_VERSION` not above the firmware's `CurrentTcb`; §3.3: committed and provisional firmware, keys of provisional firmware not above `CommittedTcb`, and the rollback to the committed firmware; §7.2, Tables 18-20: `MSG_KEY_REQ` of message version 1, `KEY_SEL` (1 is the VCEK, 0 the VLEK when one is installed), `GUEST_FIELD_SELECT` and a `TCB_VERSION` not above `LaunchTcb`; Table 102: `MSG_KEY_RSP` has a message version of its own.

### Daughter-specific deployment authority (owner decision 2026-12-20)

T §22 ordinary TDA1, native R2 callback and W6 remain unchanged. For a daughter use the original finalized successful Nitro deploy.result, exact signed TDA2 and authenticated original paid R2/K3/R7, followed only by strictly later exact mode-1 deploy.daughter.rechecked under the current Nitro epoch/registration and applicable policy; see G §3, S8 and V12. Existing wallet notifications are not daughter placement authority. Providers §VPSBG fixes the sole inert NoCloud v3 transport and independent authenticated resource comparison.
