# VPSBG Measured Boot API helper

The operator-side [helper](vpsbg.py) provides reusable console operations for
an existing VPSBG VM: inspect the server, list measured images, upload a UKI,
select an image, stop the server, delete an unused experiment image and
restrict the VM's inbound ports with a firewall. The
[SNP sealing hardware runner](../../bench/snp-sealing/run_hardware.py) uses
this helper rather than maintaining a second provider API client.

The operator helper works with existing machines. The production implementation
of section 22's VPSBG ConsolePlugin is in `crates/tee-deploy-vpsbg`.
Authenticated API receipts identify the allocation for the deployment module.
The module verifies the actual measured guest separately.


## Commands

The helper uses Python's standard library and the fixed root
`https://api.vpsbg.eu/v1`. It verifies TLS certificates and hostnames, rejects
redirects, and never retries a mutating request automatically. There is no
API-origin override, insecure TLS mode, token argument, SSH action or
new-machine ordering command. Collection pagination stays on the same pinned
collection, uses at most 50 records per page and stops after 100 pages.

Set `VPSBG_TOKEN_FILE` to a private bearer-token file outside the checkout;
omitting `--token-file` uses `~/.config/vpsbg/api-token`. The option precedes
the command. The token is read from that file and sent in the authorization
header; output and errors redact it. Set `API_SCRATCH` to a new private output
directory, `SERVER_ID` to the intended existing VM's positive numeric ID and
`VM_IP` to its independently known IP address. From the repository root:

```sh
helper=deploy/uki/vpsbg.py
mkdir -m 700 "$API_SCRATCH"
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" servers > "$API_SCRATCH/servers.json"
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" images > "$API_SCRATCH/images-before.json"
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" inspect "$SERVER_ID" > "$API_SCRATCH/server-before.json"
```

`servers` and `images` print arrays; `inspect` prints the requested server
object and requires its returned ID to match. Each successful command prints
one JSON value and exits zero. Validation, credential, HTTP, transport,
response-shape and polling failures exit nonzero with a concise diagnostic.

After the existing UKI gate passes, set `UKI` to that exact image and
`UKI_SHA256` to its trusted release-record SHA-256:

```sh
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" upload "$UKI" \
  --sha256 "$UKI_SHA256" > "$API_SCRATCH/upload.json"
EXPERIMENT_IMAGE_ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$API_SCRATCH/upload.json")
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" select "$SERVER_ID" \
  "$EXPERIMENT_IMAGE_ID" --expected-ip "$VM_IP" > "$API_SCRATCH/select-experiment.json"
```

Upload validates the nonempty regular file, its size of at most 1 GiB, safe
multipart basename and required SHA-256 before any API request. It sends the
exact bytes once and requires the returned image size to match. Its output
includes the new positive `id`, `size` and local `sha256`. Valid upload
responses use HTTP 200 or 201; other statuses fail.

**Selecting an image restarts the chosen VM.** Before its single POST,
`select` requires the exact server ID and expected IP, unlocked state and
`state.amd_sev_level == 3`. It then polls the same server until the selected
image ID matches, the server is unlocked and `state.running` is true. The
default is at most 150 polls with a 4-second interval; use `--max-polls N` and
`--poll-interval S` to set positive N and finite nonnegative S. Every poll
must retain the expected server ID, IP and SNP state. A timeout or target
change fails without a second selection POST.

Successful selection returns `status: "api-state-confirmed"` and
`attestation_verified: false`. It confirms provider API state only. Guest
readiness, a fresh boot, the actual signed launch measurement and authorization
to restore a checkpoint still require the hardware workflow.

**Stopping shuts down the chosen VM.** Like `select`, `stop` takes the exact
server ID and the expected IP. It applies the VPSBG stop of technical
section 22.2:

```sh
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" stop "$SERVER_ID" \
  --expected-ip "$VM_IP" > "$API_SCRATCH/stop.json"
```

It first inspects the server and requires the exact server ID, expected IP and
`state.amd_sev_level == 3`. If the JSON boolean `state.running` is already
false, it sends no stop request and returns `already_stopped: true`. Otherwise
it sends one `POST /servers/{id}/stop` without a body, requires HTTP 200 and
the same server ID in the acknowledgement, and polls the same server until
`state.running` is false; the acknowledgement itself confirms nothing. The
default is at most 45 polls with a 4-second interval; use `--max-polls N` and
`--poll-interval S` to set positive N of at most 45 and finite nonnegative S.
One 180-second monotonic deadline covers the inspection, the stop request,
every wait and every poll, and caps each request timeout. The urllib timeout
applies to each socket operation, so a slow transfer can exceed the 180
seconds; the stop then ends in an error. Every inspection requires `locked` to
be a JSON boolean, and every poll must retain the expected server ID, IP and
SNP state. A wrong ID, IP or SNP state, a malformed running state, a failed
request or an exhausted bound fails without a second stop request. There is no
force-poweroff fallback, and `stop` never deletes a server, disk or image.

Successful stop returns `status: "api-state-confirmed"` and `already_stopped`.
It confirms provider API state only; it does not observe the guest.

To return to an independently recorded original image, set `ORIGINAL_IMAGE_ID`
explicitly. After selecting it and verifying its fresh hardware report, delete
only the now-unused image created by this experiment:

```sh
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" select "$SERVER_ID" \
  "$ORIGINAL_IMAGE_ID" --expected-ip "$VM_IP" > "$API_SCRATCH/select-original.json"
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" delete-image \
  "$EXPERIMENT_IMAGE_ID" > "$API_SCRATCH/delete-experiment.json"
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" images > "$API_SCRATCH/images-after.json"
```

`delete-image` first lists images and requires exactly one record with the
requested ID and the JSON boolean `in_use: false`. Missing, duplicate,
malformed or attached records fail before DELETE. It sends one DELETE and
requires HTTP 204 before returning `deleted: true`. It never chooses an image
on the operator's behalf.

### Firewalls

The UKI installs no firewall, so a public port of the guest is limited only by
the provider's firewall. `firewall` attaches one new firewall to the chosen VM
whose inbound rules accept TCP only on the given ports, each from the given
sources; the provider then drops every other inbound packet and accepts all
outbound traffic while the firewall has no outbound rule. Each `--rule` is
`PORT=SOURCE`, with one IP address or `any` as the source; repeat it for each
port and address:

```sh
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" firewall "$SERVER_ID" --expected-ip "$VM_IP" \
  --rule 8700="$BASTION_IP" --rule 80=any > "$API_SCRATCH/firewall.json"
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" firewall-rules "$SERVER_ID" > "$API_SCRATCH/firewall-rules.json"
python3 "$helper" --token-file "$VPSBG_TOKEN_FILE" delete-firewall "$FIREWALL_ID" > "$API_SCRATCH/firewall-delete.json"
```

`firewall` validates every rule, then requires the exact server ID, expected IP,
unlocked state and `state.amd_sev_level == 3` before it sends one
`POST /firewalls` with the `custom` template, which has no rules, and one
`PUT /firewalls/{id}` with the rules and the server. It prints the stored
firewall, whose `servers` carry each server's `sync_status`. If the second
request fails, the new firewall filters nothing and the error names its ID for
`delete-firewall`; no request is repeated. `firewall-rules` prints the rule set
in force on the server. `delete-firewall` finds the one listed firewall with
the ID, detaches it from every server with one `PUT /firewalls/{id}` without
rules or servers, polls the listing until it shows it unattached (the detach
is asynchronous; `--max-polls` 45 at most, default 45, and `--poll-interval`,
default 4 seconds, as for `stop`), sends one
`DELETE /firewalls/{id}` and then requires the listing to show it gone or
`deleting` without servers. VPSBG answers the DELETE of an attached firewall
with 202 and keeps it active on its servers, so the order matters. It prints
`detached: true` and `status` `deleted` or `deleting`; no request is repeated.

The matching API calls are `GET /servers`, `GET /servers/{id}`,
`GET /measured-boot-images`, multipart `POST /measured-boot-images`,
`POST /servers/{id}/measured-boot` with `{"kernel_image_id": id}`,
`POST /servers/{id}/stop` without a body,
`DELETE /measured-boot-images/{id}`, `POST /firewalls`, `PUT /firewalls/{id}`,
`GET /firewalls`, `GET /servers/{id}/firewalls/effective-rules` and `DELETE /firewalls/{id}`, all
under the fixed `/v1` root.

### Daughter R2 locator

`python3 deploy/uki/daughter_launch.py OPERATOR_HEX R2_ORDER_NUMBER SERVER_NUMBER` emits the
exact frame used by the measured VPSBG adapter. It consists of these four
LF-separated lines, with the final closing brace as the last byte.

```text
#cloud-config
# gosh-sandbox-r2-locator-v2
# <96 lowercase hex characters>
{}
```

The hex decodes to the 32-byte operator account ID followed by the original R2
number and the nonzero console server number, each as an unsigned 64-bit
big-endian value. The empty mapping satisfies VPSBG's cloud-config validation. The frame carries no directives or other
fields. A stock provider cloud-config is never executed by the measured init.
Init accepts exactly one locator across NoCloud `user-data` and `vendor-data`.
Duplicate or malformed locator frames are refused.

In the production VPSBG adapter, the existing authenticated console provides
the exact machine, IP and current bootstrap OS image. The adapter checks the
order label before submitting `POST /v1/servers/{id}/reinstall` with that OS
image, the provider-required fresh bootstrap password in the separate API
password field, and only the inert frame with that machine's number in
`user_data`. It confirms the startup-script type, byte count and SHA-256 before
selecting the separately uploaded measured UKI. The former Measured Boot test recorded provider
cloud-config in `user-data` and the submitted value byte for byte in
`vendor-data`. See the test's retained receipt for that provider observation.
[Provider rule](../../specs/TEE_Miner_Providers.md)

The module guest stages the binary locator privately at
`/run/gosh-sandbox/r2-locator` and takes its candidate HTTPS IPv4 address from
the configured NoCloud `network-config`. It stages the console server number of
the frame as decimal `/run/gosh-sandbox/machine-id` and uses the existing SNP
report and AMD KDS path for public typed collateral. The measured
native reader verifies the original funded OrderInit/Terms, paid R2 and exact K3
publication before constructing Boot. The independent module appraisal
checks the new Boot against the console machine ID, console IP, reached TLS key
and the SNP policy before TDA2. R7 and W6 bind the resulting allocation.

No provider file of the seed names the console server: the `instance-id` of
`meta-data` is an opaque digest that the guest does not read. The adapter therefore
writes the number of the server that it reinstalls into the frame. The number is an
untrusted observation; a number of another server fails the module appraisal. The UKI
is release-fixed across orders and direct VLEK uses its existing native path.

Local API acceptance uses synthetic tokens and HTTP responses without provider
access:

```sh
python3 -m unittest discover -s deploy/uki -p 'test_vpsbg*.py' -v
```

The suite checks observable requests, origin/TLS guards, pagination,
upload bytes, selection/polling, stop/polling with its deadline, deletion and
credential redaction. Its result does not establish a new live provider run or
AWS module qualification.

## Historical coverage and reuse

The [2026-11-05 results](../../bench/snp-sealing/HARDWARE_RESULTS.md) record
the tested provider workflow on an existing VM. The historical run
used one-off scripts to inspect resources, select original image 467, upload
and select the actual modified image 469, return to 467, and delete only the
detached image 469. Original images 459 and 467 were preserved. The
[public receipt projections](../../bench/snp-sealing/evidence/vpsbg-2026-11-05/provider-operations.json)
retain original receipt hashes without copying credentials or local image paths.

The committed helper replaces those provider-specific one-off request bodies.
The hardware runner coordinates that client with the existing independent
[owner client](../../bench/snp-sealing/tests/owner_client.py). Its parameters
supply the host, server/image identifiers, private state directories, probe
path, expected measurements and explicit endorsement-certificate pin. These
later tools were not the source of the historical signed reports: local tests
of their portable orchestration are a separate evidence claim.

The [probe README](../../bench/snp-sealing/README.md#parameterized-hardware-workflow)
contains the complete runner inputs and ordered `preflight`,
`original-positive`, `modified-negative`, `restore-original` and `cleanup`
commands. The separate manual guest-reboot procedure retains and reports a
changed measurement rather than assuming persistence.

Every provider upload must pass the existing local UKI build/reproducibility
and QEMU boot gate in [the UKI guide](README.md) and
[the hardware runbook](../../tests/hardware/RUNBOOK.md). A measured-image API
selection is not an attestation check. Before owner authorization or secrets,
verify a fresh report against the caller's authorized measurement and full
platform policy. A reboot or image selection can change the measured context.

Keep API credentials, SSH keys and owner state outside the checkout. The
owner signing key stays on the external operator machine and is never uploaded
to the guest. Use a new evidence output directory for each run and retain the
original checkpoint in private state across restore attempts. Keep cloud image
cleanup limited to the unused image created by that experiment.

## Fresh packaged run

A separate packaged live run on 2026-11-05 at code commit
`b4d9f21b828e1e480bdca83a1db7e90df8c9e3ba` recorded PASS for all five stages
with 21 fresh signed reports. It covered nine original restore cases, a
modified-context positive and five AEAD negatives; returning to the original
image restored both original identities from the unchanged checkpoint. Cleanup
deleted run-owned image 471, and the final API listing preserved images 459
and 467. The helper SHA-256 was
`5ec4866caa751400d8fa56ceca4543a9bc6605eff6305435a226bbf2be666290`; the runner SHA-256 was
`9be5f1a125366e38689cbdcafb2c2aa2f80d6e8da0ca0eced94b5b7f380dccfb`. The
[committed packaged-run summary](../../bench/snp-sealing/evidence/vpsbg-packaged-2026-11-05-summary.json),
SHA-256 `3c7ef3c394ac8a548c8f05ea8798a3759e778533f834affd208d1d9d27afda33`,
records these outcomes. Its 21 raw signed reports remain external; the
in-repository 27-report bundle is the verifiable historical evidence.
Production admission and measured owner enforcement remain unqualified.
