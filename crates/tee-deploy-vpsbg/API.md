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
| Request | one attempt of at most 30 seconds, an answer of at most 4 MiB, never repeated by the transport |
| Credential | the operator's API token in `Authorization: Bearer`, sent to this origin only and replaced by `[REDACTED]` in every answer |
| Scope | the token acts on its one account and reads every server and image of it; a narrower scope is **not given** |
| Answer | JSON without duplicate fields; any status other than the listed ones is the error `provider` with that status |

## Account and order identifiers

**Tenant.** `GET /v1/user` answers 200 with a positive integer `id`, the account.
`tenant_sha256` is the SHA-256 of `id` in decimal ASCII without leading zeros. A
token without this answer is not accepted.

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
| List | `GET /v1/servers`, `GET /v1/measured-boot-images`, 50 entries a page | 200; every page, at most 100 and all of the same collection, else the listing is an error |
| Upload a UKI | `POST /v1/measured-boot-images`, multipart | 200 or 201; `id`, and `size` equal to the sent length |
| Seed a daughter | `POST /v1/servers/{id}/reinstall` with the current `image_id`, a fresh random `password` and `user_data` | 200 or 202; the same `id` |
| Select the UKI and start | `POST /v1/servers/{id}/measured-boot` with `kernel_image_id` | 200; the same `id` |
| Stop | `POST /v1/servers/{id}/stop` | 200; the same `id` |
| Delete a server | `DELETE /v1/servers/{id}` with `reason` and its current `hostname` | 204 |
| Delete an image | `DELETE /v1/measured-boot-images/{id}`, only when it is listed once with `in_use: false` | 204 |

## Create, launch and evidence

1. The plan must be listed exactly once and must not be marked unavailable;
   otherwise nothing is ordered.
2. After the order the plugin inspects the server first after 90 seconds and then
   every five minutes, with no bound of its own, until `status` is `active`,
   `locked` is `false`, `state.amd_sev_level` is 3 and `ip_addresses` is not
   empty. A `status` other than `processing` and `active`, or a changed set of
   addresses, is an error.
   For an existing miner server, the module first posts to the same reinstall
   endpoint with the current OS image ID and a fresh password, without launch data.
   It waits for the server to unlock and checks its identity and image before upload.
   Inspection and restart never reinstall the disk.
3. The UKI is uploaded. Its SHA-256 is computed by the plugin; the API answers
   with the size only.
4. For a daughter, `hostname` must be the order label. The plugin sends the
   40-byte locator of the order and the server's own number as `user_data` and
   waits until `startup_script` shows type `cloud_init` and the exact byte count
   and SHA-256. The seed is discovery data and authorizes nothing.
5. The UKI is selected. The start is confirmed when the server is unlocked,
   `state.running` is `true` and `state.measured_boot.kernel_image.id` is the
   uploaded image.

A later attempt may use the server of a failed one instead of a new order: steps 1
and 2 are then replaced by one inspection that requires an unlocked server with
`state.amd_sev_level` 3 and a public address. A seed that the server already
reports exactly is not sent again.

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

The endpoint is port 8700 of one address in `ip_addresses`: the numerically lowest
public IPv4 address, or else the lowest public IPv6 address. `inspect` returns
the server's address, `state.running` and the selected image, and requires
`state.amd_sev_level` 3. This is the plugin's recheck of a server; it says what the
console reports and never replaces evidence from the machine.

The API signs nothing, so the provider gives no co-signature of an assignment.
On the module route the order's own wallet signs it.

## Find, stop and delete

**Find** reads both complete listings and returns every server with the order's
`hostname` that is not absent and every image with the order's name. An error on
any page makes the whole result unknown, never empty.

**Absent server.** A server is absent when its record answers 404, or has
`status: terminated` and `delete_pending: false`.

**Stop** is sent once, and only to a running server. It is complete when
`state.running` is `false`, inspected on the schedule of an order.

**Delete.** An absent server is not deleted again. After the 204 the plugin reads
the server once more and succeeds only when it is absent; otherwise the deletion
is unconfirmed and the module calls it again. A deleted image is confirmed by a
complete listing without it; an image that is not listed is already absent.

**Disks.** The plugin reads no disk inventory and has no request for a detached
disk. It treats the disks as part of their server and relies on the provider to
remove them with it. No answer states that they are gone.

## Idempotency, errors and unknown results

No request is idempotent by an identifier, so the plugin never repeats one that
changes something within an attempt.

| Event | Meaning |
|---|---|
| Unlisted status on a change | the attempt ends with that status; it does not prove that nothing changed |
| No answer to a change | the result is **unknown**; the attempt ends |
| After either | what the attempt left is found only by the order label in both listings or by an id already received |
| No answer to an inspection while waiting | the inspection is repeated at the next interval |
| Malformed or contradictory answer | an error; never read as success or absence |
| Order without an answer, and no server with the label | the listing does not prove that the order was not accepted: a server that appears later is found by its label |

| Fact | Established by |
|---|---|
| Account | `GET /v1/user` |
| Server belongs to the order | its id from the order's answer and its `hostname` |
| Address | `ip_addresses` of the inspected server, then the certificate and evidence of the machine itself |
| Selected image | `state.measured_boot.kernel_image.id`; its content only by the launch measurement |
| Daughter seed | `startup_script` size and SHA-256 |
| Server deleted | the absent record above |
| Image deleted | the complete listing without it |
| Finished operation, erased disk | **not given** |
