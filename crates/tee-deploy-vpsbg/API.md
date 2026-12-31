# VPSBG API capability manifest of the deployment module's console plugin

A hosting profile of this plugin commits the SHA-256 of this file as
`api_manifest_sha256` (GOSH Sandbox Extensions X3). It states what the plugin in
[`src/lib.rs`](src/lib.rs) sends, what it requires of each answer and which fact
an authenticated answer establishes. A fact that the API does not give, or that
the plugin does not read, is named as such.

## Adapter artifact

`adapter_release_id` is the SHA-256 of these files, one after another and nothing
between them:

```sh
cat crates/tee-deploy-vpsbg/src/lib.rs \
  crates/tee-miner-provider-api/src/daughter_locator.rs \
  crates/tee-miner-provider-api/src/lib.rs > "$ADAPTER"
```

They are the plugin, the seed that it puts on a daughter's server, and the HTTPS
transport with the choice of a server's public address. The module embeds the
same bytes and refuses a bundle whose hosting profile names another digest. The
libraries below them, with the vendored HTTP client, are not in the artifact: they
are pinned in the repository and measured with the module image.
`src/purchase_guard.rs` is compiled only with the feature `test-purchase-guard` of
test builds and is not part of the artifact.

## Origin, TLS and credential

| Item | Rule |
|---|---|
| Origin | exactly `https://api.vpsbg.eu`; a profile with another or a second origin is refused |
| TLS | version 1.2 or later, host name verified, only the WebPKI roots compiled into the module; no redirect, no proxy, no plain HTTP |
| Request | an answer of at most 4 MiB, never repeated by the transport; the wait ends with the answer or the break of the connection |
| Credential | the operator's API token in `Authorization: Bearer`, sent to this origin only and replaced by `[REDACTED]` in every answer |
| Scope | the token acts on its one account and reads every server and image of it; a narrower scope is **not given** |
| Answer | JSON without duplicate fields; any status other than the listed ones is the error `provider` with that status |

## Account and order identifiers

**Tenant.** `GET /v1/user` answers 200 with a positive integer `id`, the account.
`tenant_sha256` is the SHA-256 of `id` in decimal ASCII without leading zeros. The
plugin then reads both complete listings, of the servers and of the images. A
token without one of these answers is not accepted.

**Order label.** The module gives a 32-byte digest of the order contract and the
order number. The server carries all of it in its `hostname`: 50 characters, the
letter `a` to `g` and 49 base-36 digits. An image has only a file name, of which
the API keeps 20 characters: `o` and the first 19 hexadecimal characters of the
digest. This is a label within one account and not a security boundary.

**Resources.** Servers and images have positive integer ids that the API
assigns. The plugin takes an id only from an answer of this origin.

**Operations.** The API gives no id of a requested operation, no request
identifier that it would recognize again and no list of unfinished operations.
The plugin reads progress only from the record of the server or image.

## Requests

| Use | Request | Accepted status and required answer |
|---|---|---|
| Plans | `GET /v1/servers/plans` | 200; `data` with a `key` in every entry |
| Order a server | `POST /v1/servers` with `plan`, `billing_cycle`, `image_id`, `name` (the order label), `amd_sev_level: 3` and a fresh random `password` | 201 or 202; `data` with exactly one server and its `id` |
| Inspect | `GET /v1/servers/{id}` | 200; the same `id` |
| List | `GET /v1/servers`, `GET /v1/measured-boot-images`, 50 entries a page | 200; every page that the API names, all of the same collection, else the listing is an error |
| Upload a UKI | `POST /v1/measured-boot-images`, multipart | 200 or 201; `id`, and `size` equal to the sent length |
| Send the launch data | `POST /v1/servers/{id}/reinstall` with the current `image_id`, a fresh random `password` and `user_data` | 200 or 202; the same `id` |
| Select the UKI and start | `POST /v1/servers/{id}/measured-boot` with `kernel_image_id` | 200; the same `id` |
| Stop | `POST /v1/servers/{id}/stop` | 200; the same `id` |
| Delete a server | `DELETE /v1/servers/{id}` with `reason` and its current `hostname` | 204 |
| Delete an image | `DELETE /v1/measured-boot-images/{id}`, only when it is listed once with `in_use: false` | 204 |

## Create, launch and evidence

1. The plan must be listed exactly once and must not be marked unavailable;
   otherwise nothing is ordered.
2. After the order the plugin inspects the server until `status` is `active`,
   `locked` is `false`, `state.amd_sev_level` is 3 and `ip_addresses` is not
   empty. A `status` other than `processing` and `active`, or a changed set of
   addresses, is an error.
   For an existing server, the module reinstalls the current OS image before upload.
   A labeled order supplies its launch data in that same request. The server ID is
   needed to prepare the launch data on a purchased server, so step 4 installs it
   there after allocation. Inspection and restart never reinstall the disk.
3. The UKI is uploaded. Its SHA-256 is computed by the plugin; the API answers
   with the size only.
4. `hostname` must be the order label. The plugin sends the launch data, the
   40-byte locator of the order, the server's own number and the port that the
   module chose, as `user_data` and waits until the server is unlocked and running
   and `startup_script` shows type `cloud_init` and the exact byte count and
   SHA-256. The bootstrap system on the disk may still install itself then
   (`state.cloud_init_installing`): the UKI does not use it. The launch data
   authorize nothing.
5. The UKI is selected. The start is confirmed when the server is unlocked,
   `state.running` is `true` and `state.measured_boot.kernel_image.id` is the
   uploaded image. A server that is unlocked and off, or on another image, fails the
   attempt at once: its guest ended.

A later attempt may use the server of a failed one instead of a new order: steps 1
and 2 are then replaced by an inspection that waits for an unlocked server with
`state.amd_sev_level` 3 and a public address. It gets new launch data with a new
port.

The only launch of this profile is a UKI on SEV-SNP (`platform: snp`,
`launch: uki`). **The API gives no attestation evidence**, and its state never
replaces it. The module obtains the daughter's signed Boot record with the SNP
report from the daughter's own HTTPS endpoint and verifies them, the launch
measurement and the order before it certifies the server.

**Resource limits.** The operator's plan fixes the vCPU count, memory and disk.
The plugin does not read their values from the API. The launch measurement covers
the vCPU count. The plugin sets no bound on the number of servers; the account's
own limits appear as a refused order.

## Endpoint, recheck and co-signature

The endpoint is the port of the launch data at one address in `ip_addresses`: the
numerically lowest public IPv4 address, or else the lowest public IPv6 address.
`inspect` returns the server's address, `state.running`, the selected image and the
SHA-256 of the launch data, and requires `state.amd_sev_level` 3. The module finds
the port again as the one whose launch data have that SHA-256; a server without
launch data serves port 8700. This is the plugin's recheck of a server; it says
what the console reports and never replaces evidence from the machine.

The API signs nothing, so the provider gives no co-signature of an assignment.
On the module route the order's own wallet signs it.

## Find, stop and delete

**Find** reads both complete listings and returns every server with the order's
`hostname` that is not absent and every image with the order's name. An error on
any page makes the whole result unknown, never empty.

**Absent server.** A server is absent when its record answers 404, or has
`status: terminated` and `delete_pending: false`.

**Stop** is sent only to a running server. It is complete when
`state.running` is `false`.

**Delete.** An absent server is not deleted again. After the 204 the plugin reads
the server once more and succeeds only when it is absent; otherwise the deletion
is unconfirmed and the module calls it again. A deleted image is confirmed by a
complete listing without it; an image that is not listed is already absent.

**Disks.** The plugin reads no disk inventory and has no request for a detached
disk. It treats the disks as part of their server and relies on the provider to
remove them with it. No answer states that they are gone.

## The end of a request, errors and unknown results

No request carries an identifier, so what a request did is read from the server
or the listing, never from elapsed time. A request stays open until its answer
or the break of its connection. After a pause of 1 s, then 2 s, 3 s and so on, the plugin reads
the state beside it: is the effect there, the request is dropped and the attempt
goes on; is it not, both stay open. A read that stays open waits for its
answer or the break of its connection, then the plugin asks again. The pause between two questions
grows the same way, or lasts as long as the API's `Retry-After` if that is longer; it paces and decides nothing.

| Request | Its effect | Accepted | No answer, 408, 429 or 5xx |
|---|---|---|---|
| Reinstallation | unlocked and running, and `startup_script` shows the exact launch data; without them, the lock came and went | inspect until it shows; unlocked again without it fails the attempt | inspect; there: go on; unlocked without it: send again |
| Upload | the complete listing shows the order's image with the sent size | the image of the answer | read the listing; there: use it; not there: send again; two: use one, delete the other |
| Selection | unlocked, running, `kernel_image.id` is the uploaded image | inspect until it shows; unlocked and off, or another image, fails the attempt at once | as for a reinstallation |
| Stop | `state.running` is `false` | inspect until it shows | as for a reinstallation |
| Detachment | `measured_boot.kernel_image` is `null` | inspect until it shows | as for a reinstallation |
| Image deletion | the complete listing does not show the image | read the listing until it shows | read the listing; still there: send again |
| Server deletion | the server is absent | read the server | read the server; still there: send again |
| Server order | the listing shows a new server with the order's label | inspect until step 2 is complete | read the listing; there: use it; not there: the attempt fails, and the order is not sent again |
| Inspection, listing | the answer | use it | ask again |

A refusal because the server is locked is no failure: the plugin asks until it
is unlocked and sends the request again. An upload that finds no place deletes
the images of ended orders and is sent again; the API names no greatest number
of images and the plugin assumes none. An image in use is detached first. Any
other refusal ends the attempt with its status. A malformed or contradictory
answer is an error, never read as success or absence.

A server order without an answer, and no server with the label: the listing does
not prove that the order was not accepted.

| Fact | Established by |
|---|---|
| Account | `GET /v1/user` |
| Server belongs to the order | its id from the order's answer and its `hostname` |
| Address | `ip_addresses` of the inspected server, then the certificate and evidence of the machine itself |
| Selected image | `state.measured_boot.kernel_image.id`; its content only by the launch measurement |
| Launch data | `startup_script` size and SHA-256 |
| Server deleted | the absent record above |
| Image deleted | the complete listing without it |
| Finished operation, erased disk | **not given** |
