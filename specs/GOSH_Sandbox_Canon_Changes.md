# GOSH Sandbox — companion canon amendments

**Native authority, finality and funding (owner decision 2026-12-09).** Apply M §5's Native chain authority and Native reserves and finality rules to this document. The application consumes authenticated finalized native facts and the AVM-prescribed deterministic execution snapshot, not an independently reconstructed payment, replay or finality protocol. Only native-required execution/storage funding and explicitly required business amounts remain. A non-final native result is awaited through the existing native interface; it never becomes a failure by timeout or silence. No ordinary-transfer receipt ledger, arbitrary contingency amount, or duplicate native guarantee is an application requirement.

**Historical Old/New disposition (2026-12-09).** The historical pairs below are retained for review history, not active conflicting obligations. The New texts for a daughter are the exception and are in force, because no other document states them: the module's work for a daughter (C1), section 22 of the technical specification (C5, C6), the call of the seller program for protected inference (C7.1), the error codes (C8), V12 and the daughter events (C10), K3 (C11), the deployment module's rules (C13), R2, R3 and R7 (C15) and the refusal events (C16). Where C21, C22 or the current text of M, T, G, I, S or X says otherwise on the same point, that text controls. The revised M G6/G8/G11/B3/B5/B7/B14/S5/S9/W1/W7/P19/C6/C10, Sandbox X2/X7.2/X11/X13 and B §5 replace every historical requirement for a duplicate payment/retry/receipt protocol or arbitrary funding cushion. In particular any old fixed tariff, payer-credit, repeated close/reclaim, sponsor or ordinary payment debt language has no implementation or acceptance authority. The operative edits are made in those source specifications, not by accepting all historical proposals again.

**Owner decisions (2026-12-02).** The full-release operating rules in [GOSH Sandbox and TEE Miner — full product interfaces](GOSH_Sandbox_Extensions.md) X1–X14 (including the subsections) are normative for this proposal and replace contradictory previous proposals. There is no compute-only release stage, separate sponsor, Ordos-specific trusted module, unverified TEE label or independent blockchain proof/time protocol.

**Simplicity rule (owner, 2026-12-03).** Extend only the behavior not already supplied by the existing AVM, TEE Miner and provider interfaces. Preserve the native economic and security semantics. No independent wallet-root registration, custom fee ledger, extra approval handshake, duplicate transport protocol, or state-layout prescription merely to facilitate a proof. Native costs are actual SDK/runtime charges, not deterministic advance prices. All confidentiality, attestation, isolation, revocation, actual cleanup and once-only economic obligations remain binding. This is the operating specification; proof and implementation qualification are separate.

**Concrete security protocol.** [GOSH Sandbox Security Protocol](GOSH_Sandbox_Security_Protocol.md) is normative for this proposed revision: S1–S7 specify actor authority, native evidence, chain time (P13) and revocation, measured signing, public transport, key lifecycle, cleanup and corrected event/profile interfaces. S8 names unresolved exact dependencies that block the relevant path; it is not a claim of qualification. Where a previous proposed clause is less specific or conflicts, the Security Protocol controls. Ordinary TEE Miner, native custody and owner-approved economics are unchanged.

Exact English Old/New texts. The New texts named above are accepted canon; the others are history. Source: the reviewed #140 pairs at d0d28ef5 and the simplified rental candidate at 2d18614187ea7b9fbda177c3f3251d8c52f225b5. Per-offer prerequisite e61655d0 applies to optional native inference; pinned Boosts inputs at afd7ace6 relate to optional referral. X1–X10 supersede the earlier compute-only staging, sponsor, Ordos and export proposals. All full-release interfaces require review, not separate product approval. O, T, M and B denote the original overview, technical, market and Boosts documents. Every retained Old byte is unchanged. C17.3 adds the exact M §3.1 two-topic exception from the current baseline.

The independent customer-owned funded order names one selected seller at Init, as defined in GOSH_Sandbox.md. The retained external adapter/custody rules preserve original placement, R2/R3/R7 financial separation, operator-authorized recheck and existing native fee/error paths. R2 freezes the exact independent order and its selected seller. The module independently verifies the funded buyer order and equality of the seller before provider mutation. The fixed buyer order releases recorded rentals only on CLOSED; an original ordering wallet may dispose of its unrecorded module delivery without waiting for buyer-order release. W4 uses the existing invoice envelope and checks the actual derived wallet against the fixed seller. There is no common order DApp, factory, slot-release or customer activation. Existing inference and Boosts paths remain unchanged.

### C1.1 O

Old

```text
The cloud account belongs to the module operator. Whoever controls it could redirect a machine's address to other hardware, so GOSH admits each module operator once, by deploying its order contract (`TEE_Market.md` K1); no call withdraws one admitted module operator. The seller receives the running miner, binds it to the seller's contract and supplies inference credentials. A seller that is not itself that module operator does not receive cloud-account access that could replace the image or reassign its address. The module does not follow a machine after it delivered it: its work ends at the start of the machine, and the rest is the machine owner's. The seller orders its machine on chain (`TEE_Market.md` R2); the machine itself is paid for by the module operator's account at the provider. The module accepts deployment orders only from its module operator's order contract; its bound module operator only binds and registers it, gives it the account credentials and calls `recheck` for a machine that needs a new certificate (technical section 22); a recheck sends its new certificate on chain like a deployment answer, to the seller wallet whose order delivered the machine (technical sections 22, 22.5 and 22.6). Exact certificate, attestation, renewal and shutdown rules are in technical sections 5, 8.1 and 22.
```

New

```text
The cloud account belongs to the module operator. Whoever controls it could redirect a machine's address to other hardware, so GOSH admits each module operator once, by deploying its order contract (`TEE_Market.md` K1); no call withdraws one admitted module operator. The seller receives the running miner, binds it to the seller's contract and supplies inference credentials. A seller that is not itself that module operator does not receive cloud-account access that could replace the image or reassign its address. The module does not follow a machine after it delivered it: its work ends at the start of the machine, and the rest is the machine owner's. The seller orders its machine on chain (`TEE_Market.md` R2); the machine itself is paid for by the module operator's account at the provider. The module accepts deployment orders only from its module operator's order contract; its bound module operator only binds and registers it, gives it the account credentials and calls `recheck` for a machine that needs a new certificate (technical section 22); a recheck sends its new certificate on chain like a deployment answer, to the seller wallet whose order delivered the machine (technical sections 22, 22.5 and 22.6). Exact certificate, attestation, renewal and shutdown rules are in technical sections 5, 8.1 and 22. For a separately admitted GOSH Sandbox daughter, the module delivers a verified machine for the exact funded pending Sandbox order and its selected seller named in the paid daughter order. It disposes of that exact rental on the original ordering wallet's verified R7 order and confirms disposal on chain. Before R7 records delivery the wallet may elect undelivered disposal. After recorded delivery the exact buyer order must authorize release after CLOSED (market R7/D5 and technical section 22.6). This exception applies only to daughters. For a daughter release that retires before delivery, use the daughter-only funded disposition in R7 and D5.
```

### C1.2 O

Old

```text
The module does not keep the seller's secrets and does not see requests: it only orders the machine, takes the report and signs the certificate. It does not replace the miner's registration: the miner registers itself, and the deployment certificate is one of the conditions of registration. The certificate fields, the module interface, the console plugin and the verification rules are in technical specification §22.
```

New

```text
The module does not keep the seller's secrets and does not see requests: for a miner it orders the machine, takes the report and signs the certificate. For a GOSH Sandbox daughter it also delivers a machine for a funded rental and performs the ordered deletion in §6.3; it also deletes the host itself once the funded order ended (D5). It does not replace the miner's registration: the miner registers itself, and the deployment certificate is one of the conditions of registration. The certificate fields, the module interface, the console plugin and the verification rules are in technical specification §22. For a daughter the module performs the verified disposal ordered under R7 and §6.3, including the original wallet's undelivered disposition before R7 records delivery.
```

### C2.1 O

Old

```text
5. Creating and funding the seller's wallet stay outside the TEE; the seller program receives the seller's wallet key from the miner.
```

New

```text
5. Creating and funding the seller's wallet stay outside the TEE; the seller program receives the seller's wallet key from the miner. The seller owns the dedicated native ordering wallet for each exact module-hosted order and uses ordinary wallet custody/recovery under S8.2. Retain original order identity and recover the original wallet before repeating any native effect. No root binding or new key-management protocol. Ordering wallet remains separate from parent seller and customer inference wallet.
```

### C3.1 T

Old

```text
| `POST /v1/handover` | — | §10.11 |
```

New

```text
| `POST /v1/handover` | — | §10.11 |
| `POST /v1/sandbox/sign` | — | Existing authenticated measured seller tool only (GOSH Sandbox §4) |
| `POST /v1/sandbox/qualify` | — | Authenticated inference seller tool; required for TEE-flagged offers under X6 |
| `POST /v1/sandbox/profile_state` | — | Authenticated measured seller tool; X6.2 observed profile state |

```

### C4.1 T

Old

```text
| request certificate | — | in the receipt, §10.8 |
```

New

```text
| request certificate | — | in the receipt, §10.8 |

**Sandbox signing.** Only the existing authenticated measured seller tool socket accepts `POST /v1/sandbox/sign`. Use the exact request and response forms in GOSH Sandbox Interfaces §4.1. Build SBC3 using GOSH Sandbox §4, deriving the scope, subject, digest and auxiliary data from the installed identity and checked typed records. For ASSIGNMENT, take the verified typed facts of GOSH Sandbox §4 and Interfaces §4.1 from that same isolated tool socket. The measured sandbox service verifies the exact allocation, authenticated funded pending open order under GOSH Sandbox §2, the selected seller, the path-specific key and the challenge on verified Boot TLS. Build Assignment with the installed seller wallet as seller_wallet. For LEASE_DELIVERED use subject zero, with the installed canonical seller wallet public key as auxiliary data. Do not sign stock offers. The miner takes the network from its installed owner binding, checks scope and types, constructs the canonical Assignment and strictly verifies the co-signature over its digest before signing it. The miner has no chain or daughter I/O. Other sockets have no such route (404 `not_found`). Invalid encoding or scope is 400 `malformed`, an invalid co-signature is 401 `bad_signature` and missing installed binding or verified time is 503 `not_ready`. No operation accepts a caller-selected digest.
```

### C4.2 T

Old

```text
| Market offer | ASCII `tee-market/v1/offer` and the byte 0x00 | the offer bytes of `TEE_Market.md` G10, built by the miner (§10.10) |
```

New

```text
| Market offer | ASCII `tee-market/v1/offer` and the byte 0x00 | the offer bytes of `TEE_Market.md` G10, built by the miner (§10.10) |
| Sandbox certificate | — | the SBC3 123-byte preimage of GOSH Sandbox §4 |
| Sandbox assignment | — | the canonical Assignment bytes of GOSH Sandbox §4, including its domain |
| Secure Inference qualification | — | canonical Qualification bytes under X6 |
```

### C5.1 T

Old

```text
The deployment module takes paid orders from the chain and returns signed answers, so deployment does not depend on an operator connection. It is a separate program built on the miner core (overview section 6). It reuses `sign`, `kem`, owner binding, secret handling, the key manifest and attestation, with console plugins instead of inference plugins and no inference endpoint. Sections 22.1–22.4 concern deploying and certifying the target miner, including the module's outbound connection to it. A deployment starts only from an order on chain, a `deploy.order` event of its module operator's order contract `miner.order`, whose address the module computes from its owner binding (`TEE_Market.md` K1), which the module reads through the network node; its signed answer goes through the module's own wallet to the Nitro verifier contract, which checks it and sends it to the seller wallet that placed the order (`TEE_Market.md` 4.10, R2, V12, D1 to D3). Section 22.5 specifies the module's own operator transport and the authorization of its remaining operator calls: the module attests its own TLS key in a strict manifest v2 and serves only TLS 1.3. Section 22.6 specifies the signed answer of a deployment and the restart rule. The module also follows the Nitro verifier contract's `tee.policy` and `tee.verifier.times` events (`TEE_Market.md` D1): it exits, so that its restart makes a new key, when a passed critical `nitro` change has an `effective_at` later than its start, the newest block time of the first event view it accepted, and answers its own `POST /v1/attest`, through which it registers, only while its event view is at most that contract's `challenge_s` (`TEE_Market.md` V11) behind, else `503 not_ready`; from that `effective_at` on its registration no longer counts (`TEE_Market.md` V8). It also exits, so that its restart makes a new key, when the latest `tee.release.added` names a module release other than its running image (`TEE_Market.md` K3, D1). A shorter event replay leaves the module using its last accepted event view for outstanding work until the event source catches up. The module follows its event view in the background while it deploys. Loading an account session does not authenticate later callers of the module's operator API; only the bound module operator's per-request signature does.
```

New

```text
The deployment module takes paid orders from the chain and returns signed answers, so deployment does not depend on an operator connection. It is a separate program built on the miner core (overview section 6). It reuses `sign`, `kem`, owner binding, secret handling, the key manifest and attestation, with console plugins instead of inference plugins and no inference endpoint. Sections 22.1–22.4 concern deploying and certifying the target miner, including the module's outbound connection to it. A deployment starts only from an order on chain, a `deploy.order` event of its module operator's order contract `miner.order`, whose address the module computes from its owner binding (`TEE_Market.md` K1), which the module reads through the network node; its signed answer goes through the module's own wallet to the Nitro verifier contract, which checks it and sends it to the seller wallet that placed the order (`TEE_Market.md` 4.10, R2, V12, D1 to D3). Section 22.5 specifies the module's own operator transport and the authorization of its remaining operator calls: the module attests its own TLS key in a strict manifest v2 and serves only TLS 1.3. Section 22.6 specifies the signed answer of a deployment and the restart rule. The module also follows the Nitro verifier contract's `tee.policy` and `tee.verifier.times` events (`TEE_Market.md` D1): it exits, so that its restart makes a new key, when a passed critical `nitro` change has an `effective_at` later than its start, the newest block time of the first event view it accepted, and answers its own `POST /v1/attest`, through which it registers, only while its event view is at most that contract's `challenge_s` (`TEE_Market.md` V11) behind, else `503 not_ready`; from that `effective_at` on its registration no longer counts (`TEE_Market.md` V8). It also exits, so that its restart makes a new key, when the latest `tee.release.added` names a module release other than its running image (`TEE_Market.md` K3, D1). A shorter event replay leaves the module using its last accepted event view for outstanding work until the event source catches up. The module follows its event view in the background while it deploys. Loading an account session does not authenticate later callers of the module's operator API; only the bound module operator's per-request signature does.

**Daughters.** Retain the §22.1 console, IP certificate and same-connection TLS checks. Use the pre-assignment Boot proof of GOSH Sandbox §3, including on recheck, under the effective release and policy. Use TDA2 for daughters. The supervisor assigns the exact funded pending order only after the original ordering wallet and measured selected parent authenticate the assignment of that verified boot. Enable customer execution only after the exact committed delivery of the fixed seller is proved.
```

### C5.2 T

Old

```text
    /// Delete this exact unused machine to remove a failed attempt's cost (section 22.6).
```

New

```text
    /// Delete this exact unused machine or an authorized daughter and its ephemeral disks (section 22.6).
```

### C5.3 T

Old

```text
- `GET /v1/status`: as §9.1, with the field `providers` instead of `profiles`: for each plugin, `ready` and the list of admitted miner `release_id`s that are in the module image.
```

New

```text
- `GET /v1/status`: as §9.1, with the field `providers` instead of `profiles`: for each plugin, `ready` and the list of admitted miner and deployable daughter `release_id`s that are in the module image. For each ready provider profile whose active console session returned a daughter tenant commitment from `ConsolePlugin::activate`, add `tenant_sha256` as 32 bytes in lowercase hex. Presence states that the session proved the daughter resource-scope capability. Omit it when that proof is absent or the session is no longer active. Use the digest stored with the active session in that profile, including after credential replacement. The module operator reads this status; a seller takes its facts before a payment from the chain (GOSH Sandbox §3).
```

### C5.4 T

Old

```text
- **Deployment order.** The module takes paid orders only from the chain, so the operator API cannot start an unpaid deployment. A deployment starts from an open order, a `deploy.order` event of its module operator's order contract with the hosting provider's `name` and `release_id` (`TEE_Market.md` R2, D1); the order carries no plan; the operator API has no deployment call. The module selects the policy-admitted UKI bytes from its own image, verifies their SHA-256, and calls the console plugin's `deploy`. It obtains the new machine ID and expected public IP exclusively from the authenticated console result. It waits for the miner's certificate and HTTPS API, trying the miner and inspecting the machine at the console every 5 s until the miner answers, performs the complete checks in section 22.1 and compares the verifier's authenticated release ID with the requested release. It then signs DeployCert and answers the order with it, `machine_id`, `image_id` and `address` (section 22.6). Unknown provider or a requested release absent from the module image answers `not_found` at step `request` before console mutation, console failure `provider_error`, including the console reporting the started machine not running, which ends the wait, and a measurement/release mismatch follows section 22.2. Every failure answer names the failed step and the console IDs the deployment obtained (section 22.6). The UKI SHA-256 is not compared directly with a raw SNP launch measurement. The console plugin's Measured Boot selection completes when the console reports that machine unlocked, running and booted from the selected image; it inspects every 5 s, with no bound of its own, and never reissues the selection, because the console can keep its restart lock for several minutes after the guest has booted. The plugin's order of a machine completes when the console reports the machine active and unlocked with its address; until then the plugin inspects the order every 5 s, with no bound of its own, and never reissues it, because a second order would buy a second machine. It fails at step `order` with `provider_error` only when the console refuses the order or reports it failed; an inspection that gets no answer, HTTP 429 or an HTTP 5xx is repeated at the next one. The module builds the plan itself: the `params` of the default plan of that provider's profile in its image, or exactly `{"server_id":<positive integer>}` when it reuses the machine of a failed attempt of the same order (section 22.6), which deploys onto that existing machine of the module operator's account instead of ordering one: the console plugin orders nothing, inspects that exact machine, uploads the release UKI, selects it in Measured Boot and restarts the machine, taking the machine ID and public IP from the authenticated console. A machine that does not exist in the account, does not support SEV-SNP or is locked by the console is refused before any mutation, so no image is left behind. Everything after the plugin's `deploy` is unchanged, including the checks of section 22.1, DeployCert, and the section 22.2 shutdown of that machine after a mismatch. A deployment runs to completion once it starts: the order, the readiness wait, the checks of section 22.1 and DeployCert signing, or the shutdown of section 22.2 after a mismatch; the seller can bind the running miner at any time (section 9.2). Running to completion does not extend to the module's own termination: on SIGTERM the module exits at once and drains nothing, and after its restart it answers the interrupted order with a failure (section 22.6). In a Nitro Enclave the host cannot signal the module: its stop is the enclave's termination (`nitro-cli terminate-enclave`), which, like a crash, drains nothing either.
```

New

```text
- **Deployment order.** The module takes paid orders only from the chain, so the operator API cannot start an unpaid deployment. A deployment starts from an open order, a `deploy.order` event of its module operator's order contract with the hosting provider's `name` and `release_id` (`TEE_Market.md` R2, D1); the order carries no plan; the operator API has no deployment call. For a miner the module selects the policy-admitted UKI from its own image and verifies its SHA-256. For a daughter it selects and checks the packaged artifact for that release and platform against the separate daughter entry as above. Before console mutation for a daughter, independently prove its exact paid R2 order and the actual funded pending open buyer order using GOSH Sandbox §2, including the immutable order package/selection, actual source, committed init, current state, exact terms, selected seller matching the original R2. A seller wallet authorization alone does not establish that check. Refuse to start a new provider create on invalid or unknown proof; existing disposal and recovery of actual resources remain possible. Require the exact selected provider profile to be ready and list the requested daughter release. It then calls the console plugin's `deploy`. It obtains the new machine ID and expected public IP exclusively from the authenticated console result. It waits for the target's certificate and HTTPS API, trying the target and inspecting the machine at the console every 5 s until the target answers, performs the complete checks in section 22.1 and compares the verifier's authenticated release ID with the requested release. It then signs DeployCert and, for daughters, the TDA2 record, and answers the order with `machine_id`, `image_id` and `address` (section 22.6). Unknown provider or a requested release absent from the module image answers `not_found` at step `request` before console mutation, console failure `provider_error`, including the console reporting the started machine not running, which ends the wait, and a measurement/release mismatch follows section 22.2. Every failure answer names the failed step and the console IDs the deployment obtained (section 22.6). The UKI SHA-256 is not compared directly with a raw SNP launch measurement. On the existing SNP measured-boot UKI path, the console plugin's Measured Boot selection completes when the console reports that machine unlocked, running and booted from the selected image; it inspects every 5 s, with no bound of its own, and never reissues the selection, because the console can keep its restart lock for several minutes after the guest has booted. The plugin's order of a machine completes when the console reports the machine active and unlocked with its address; until then the plugin inspects the order every 5 s, with no bound of its own, and never reissues it, because a second order would buy a second machine. It fails at step `order` with `provider_error` only when the console refuses the order or reports it failed; an inspection that gets no answer, HTTP 429 or an HTTP 5xx is repeated at the next one. For a daughter, a console deployment without a terminal response within one hour of the attempt's start ends the attempt: the module deletes the machine and image the console identified and answers that order with `provider_timeout` at the reached step, never with a success; inspections and wrong-host replacements do not reset the hour. The module builds the plan itself: the `params` of the default plan of that provider's profile in its image, or exactly `{"server_id":<positive integer>}` when it reuses the machine of a failed attempt of the same order (section 22.6), which deploys onto that existing machine of the module operator's account instead of ordering one: the console plugin orders nothing and inspects that exact machine before mutation. The selected measured console profile determines its supported platform and artifact launch path; list only daughter releases compatible with that path in status. The profile's activated session is used for `check_reuse` and `deploy`; both check the allocation against that same path. For the existing SNP measured-boot UKI path, verify SEV-SNP support, upload the release UKI, select it in Measured Boot and restart the machine. For an admitted TDX dstack daughter, require TDX support and the profile's qualified measured launch of the selected artifact, not SEV-SNP or UKI selection. Take the machine ID and public IP from the authenticated console. Refuse a nonexistent, locked or wrong-platform/artifact allocation before mutation, so no image is left behind. A new daughter allocation must meet the same platform and artifact requirements as a reused allocation. Everything after the plugin's `deploy` retains the checks of section 22.1, the exact measured release and live TLS identity, DeployCert (and TDA2 for a daughter), and the section 22.2 shutdown of that machine after a mismatch. A deployment runs to completion once it starts: the order, the readiness wait, the checks of section 22.1 and DeployCert signing, or the shutdown of section 22.2 after a mismatch; the seller can bind the running miner at any time (section 9.2). Running to completion does not extend to the module's own termination: on SIGTERM the module exits at once and drains nothing, and after its restart it answers the interrupted order with a failure (section 22.6). In a Nitro Enclave the host cannot signal the module: its stop is the enclave's termination (`nitro-cli terminate-enclave`), which, like a crash, drains nothing either. A daughter order stops at effective retirement or authorized disposal and follows market D5 for terminal settlement and exact cleanup. The preceding requirement to complete a miner attempt remains in force.
```

### C5.5 T

Old

```text
The module generates an unpredictable 32-byte challenge and obtains both the evidence and the peer's leaf certificate from that same response connection. It runs the ordinary shared verifier with its own challenge, trusted policy, collateral and validation time. It then requires strict manifest v2, verifies that the exact manifest bytes hash to the returned `key_manifest_hash`, and compares `tls_spki_sha256` with `SHA-256(DER SubjectPublicKeyInfo)` extracted from that connection's leaf certificate. The hash is taken from the validated evidence, never from a status reply or an HTTP-supplied verification boolean. Use a full certificate-bearing TLS handshake for each certification attempt; initially disable TLS session resumption and 0-RTT.
```

New

```text
The module generates an unpredictable 32-byte challenge and obtains both the evidence and the peer's leaf certificate from that same response connection. For a miner it runs the ordinary shared miner verifier with its own challenge, trusted policy, collateral and validation time. It then requires strict manifest v2, verifies that the exact manifest bytes hash to the returned `key_manifest_hash`, and compares `tls_spki_sha256` with `SHA-256(DER SubjectPublicKeyInfo)` extracted from that connection's leaf certificate. The hash is taken from the validated evidence, never from a status reply or an HTTP-supplied verification boolean. Use a full certificate-bearing TLS handshake for each certification attempt; initially disable TLS session resumption and 0-RTT.

For a miner the ordinary manifest v2 and miner REPORT_DATA checks above apply. For an admitted daughter select the expected Boot stage from the provisioning operation, run the shared platform, measurement and collateral checks with the fresh Boot challenge, and verify daughter-domain REPORT_DATA over the exact Boot record and the SPKI of the actual connection. Use the §22.1 live IP certificate check and GOSH Sandbox §3 Boot proof at `/v1/sandbox/attest`. Compare the attested SPKI, exact allocation, requested release and certified IP before signing TDA2.
```

### C5.6 T

Old

```text
The module deletes unused resources separately after the failure answer and before the next attempt, so failed attempts do not leave costs behind (section 22.6). The earlier no-deletion fallback rule concerns only mismatch handling: deletion cannot stand in for confirmed shutdown, change its answer code or authorize a certificate. Exact machine, provider, captured session, confirmation and shutdown bounds remain unchanged; `recheck` does not initiate these deletions.
```

New

```text
The module deletes unused resources separately after the failure answer and before the next attempt, so failed attempts do not leave costs behind (section 22.6). The earlier no-deletion fallback rule concerns only mismatch handling: deletion cannot stand in for confirmed shutdown, change its answer code or authorize a certificate. Exact machine, provider, captured session, confirmation and shutdown bounds remain unchanged; `recheck` does not initiate these deletions.

For disposal of a delivered daughter follow the verified on-chain request in §22.6, or the proved end of its funded order under D5. The failed-attempt cleanup procedure above remains available for undelivered resources.
```

### C5.7 T

Old

```text
- `POST /v1/recheck` gives a machine a new DeployCert. A machine needs it when a critical `nitro` change raised `nitro_epoch` and so voided the machine identity its seller wallet keeps (`TEE_Market.md` K4, W3), or when its hardware changed, so that its DeployCert no longer names it. A module restart, a new module key or a new module release alone needs no recheck. It takes `{"provider":"<provider id>","machine_id":"<id>"}`. It stays an operator call of the bound module operator for one machine. Besides its HTTPS answer to the operator, a successful recheck sends its DeployCert on chain as a success answer of section 22.6 with `order` 0 and the wallet of the order that delivered the machine, which the module finds by the `machine_id_sha256` of that order's success `deploy.result` with its module operator and by the provider of that order; without one the recheck answers `404 not_found`. Its `image_id` is the image that the authenticated console reports the machine booted from, and when the console names none the recheck fails with `provider_error` and sends no answer (`TEE_Market.md` D2, V12). Nothing is sent on chain for a failure, and the module does not repeat a recheck. It obtains that exact machine's current IP from the authenticated console and repeats all of section 22.1 with a fresh challenge before issuing a new DeployCert. It accepts no caller-supplied IP, TLS key or verification result. Recheck does not automatically stop an existing machine on failure.
```

New

```text
- `POST /v1/recheck` gives a machine a new DeployCert. A machine needs it when a critical `nitro` change raised `nitro_epoch` and so voided the machine identity its seller wallet keeps (`TEE_Market.md` K4, W3), or when its hardware changed, so that its DeployCert no longer names it. A module restart, a new module key or a new module release alone needs no recheck. It takes `{"provider":"<provider id>","machine_id":"<id>"}`. It stays an operator call of the bound module operator for one machine. Besides its HTTPS answer to the operator, a successful miner recheck sends its DeployCert on chain as a success answer of section 22.6 with `order` 0 and the wallet of the order that delivered the machine, which the module finds by the `machine_id_sha256` of that order's success `deploy.result` with its module operator and by the provider of that order; without one the recheck answers `404 not_found`. Its `image_id` is the image that the authenticated console reports the machine booted from, and when the console names none the recheck fails with `provider_error` and sends no answer (`TEE_Market.md` D2, V12). Nothing is sent on chain for a failure, and the module does not repeat a recheck. It obtains that exact machine's current IP from the authenticated console and repeats all of section 22.1 with a fresh challenge before issuing a new DeployCert. It accepts no caller-supplied IP, TLS key or verification result. Recheck does not automatically stop an existing machine on failure. For an admitted daughter, find the exact console machine and provider in the original certified and recorded delivery for this operator. If none matches, return `404 not_found`. A successful daughter recheck uses the original paid order number in TDA2 and carries its original delivery hash. Repeat the GOSH Sandbox §3 and Interfaces §4.2 Boot check on the same authenticated connection. A changed boot TLS key requires a fresh certificate and such a recheck before use. The miner path remains TDA1 with order zero.
```

### C5.8 T

Old

```text
The module trusts summaries only from its fixed Nitro verifier address with its module operator and for the order and ordering wallet it follows, and for each recheck answer it sent. A pending answer is acknowledged only by a summary with its order, wallet, module operator, attempt and exact `answer_sha256`; a recheck answer's summary has `order` 0, the wallet it was sent to, its module operator, `attempt` 1 and that exact `answer_sha256`. A recheck answer is sent once, and a module restart drops a pending one (`TEE_Market.md` D2). Recovery reads attempt numbers, success or failure, steps, codes and resource references from these summaries; it does not recover signed answers from events. It resolves references by hashing IDs returned by existing authenticated order-label discovery, preserves all delivered resources named by any authenticated success summary through those hashes, and retries cleanup of all other labelled resources, including omitted deletion debt. Provider resource IDs in signed answers retain their 255-byte bounds. The success address is the certification IP literal, bounded to 45 ASCII bytes even though its length-prefix encoding can represent more.
```

New

```text
The module trusts summaries only from its fixed Nitro verifier address with its module operator and for the order and ordering wallet it follows, and for each miner recheck answer it sent. A pending answer is acknowledged only by a summary with its order, wallet, module operator, attempt and exact `answer_sha256`; a miner recheck answer's summary has `order` 0, the wallet it was sent to, its module operator, `attempt` 1 and that exact `answer_sha256`. A recheck answer is sent once, and a module restart drops a pending one (`TEE_Market.md` D2). Recovery reads attempt numbers, success or failure, steps, codes and resource references from these summaries; it does not recover signed answers from events. It resolves references by hashing IDs returned by existing authenticated order-label discovery, preserves all delivered resources named by any authenticated success summary through those hashes, and retries cleanup of all other labelled resources, including omitted deletion debt. Provider resource IDs in signed answers retain their 255-byte bounds. The success address is the certification IP literal, bounded to 45 ASCII bytes even though its length-prefix encoding can represent more.

For a daughter recheck use the fixed Nitro contract's `deploy.daughter.rechecked` event. Verify its digest against the originating TDA2 input, with mode 1, the exact original nonzero order, ordering wallet, module operator, attempt 1 and original certified delivery digest. Use the same one-send rule. For a daughter delivery recover the original signed TDA2 from the Nitro transaction that produced the code contract's certification input; check the digest, emitter and message linkage before using the certification or recovering R7 notification.
```

### C5.9 T

Old

```text
`machine_id`, `address`, `image_id` and `resource_id` are UTF-8 of at most 255 bytes; an absent deployment ID has length 0. `delete_failures` lists at most 16 outstanding failed or unconfirmed deletions of this order at the time of the answer, oldest first, on success as well as failure, with no empty or duplicate resource entries; the count is zero when none remain. Any excess entries remain due for retry even though this bounded answer omits them; a count above 16 is malformed. After a restart following success, label discovery recovers omitted deletions while the success body's required `machine_id` and `image_id` protect the delivered resources. The module sends `deploy_answer{answer, answer_sig}` through its standard wallet to the Nitro verifier contract (`TEE_Market.md` D2); the module's wallet adds the module's registration (W4), and that contract checks the sender, the registration and the signature, emits the bounded `deploy.result` summary below and sends the full answer and signature in `deploy.order.success` or `deploy.order.failure` to the wallet (V12), which accepts it only from the Nitro verifier contract (W6); a recheck answer has `order` 0 and as `image_id` the image the console reports booted.
```

New

```text
`machine_id`, `address`, `image_id` and `resource_id` are UTF-8 of at most 255 bytes; an absent deployment ID has length 0. `delete_failures` lists at most 16 outstanding failed or unconfirmed deletions of this order at the time of the answer, oldest first, on success as well as failure, with no empty or duplicate resource entries; the count is zero when none remain. Any excess entries remain due for retry even though this bounded answer omits them; a count above 16 is malformed. After a restart following success, label discovery recovers omitted deletions while the success body's required `machine_id` and `image_id` protect the delivered resources. The module sends `deploy_answer{answer, answer_sig}` through its standard wallet to the Nitro verifier contract (`TEE_Market.md` D2); the module's wallet adds the module's registration (W4), and that contract checks the sender, the registration and the signature, for TDA1 emits the bounded `deploy.result` summary below and sends the full answer and signature in `deploy.order.success` or `deploy.order.failure` to the wallet (V12), which accepts it only from the Nitro verifier contract (W6); a TDA1 recheck answer has `order` 0 and as `image_id` the image the console reports booted. For TDA2 use V12. Mode 0 emits the same attempt summary. Mode 1 is the daughter recheck and uses the original nonzero order.
```

### C5.10 T

Old

```text
**Event summary.** `deploy.result` contains `order` u64, `wallet` bytes64, `operator` bytes32 (the module operator's account id), `attempt` u64 in 1..=4294967295, `kind` u64 (0 success, 1 failure), `step` u64 (the failure step above, or 4 on success), `code` bytes32 (the zero-padded ASCII failure code, or zeros on success), `machine_id_sha256` bytes32, `image_id_sha256` bytes32, `answer_sha256` bytes32 and `failed_ids`, 4 bytes for each `delete_failures` entry in answer order: the first 4 bytes of SHA-256(`kind ‖ 0x00 ‖ id`), `kind` being the ASCII `machine` or `image` and `id` the exact UTF-8 ID. Resource references are SHA-256 of the exact UTF-8 IDs; an absent ID uses SHA-256 of empty bytes. `answer_sha256` is SHA-256 of the exact signed TDA1 answer, without its signature. With its topic, event name and field names the summary is 426 bytes plus 4 per deletion failure, at most 490 bytes for 16, within the event limit of market §3.1 for every ID length. It carries no DeployCert, raw IDs, full deletion list, answer or signature. The verifier still checks the full answer, binding and signature before emitting it; the ordering wallet receives that full checked answer and signature unchanged. On success the verifier additionally emits `deploy.success` with `order` u64, `wallet` bytes64, `operator` bytes32, `deploy_cert` bytes220 (the 156-byte signed data followed by the 64-byte certificate signature), and `address`, the certification endpoint's ASCII public IP literal of at most 45 bytes, without scheme, port or brackets. With the verifier's bytes64 address topic, 14-byte event name and 37 field-name bytes, this event uses at most `64 + 14 + 37 + 8 + 64 + 32 + 220 + 45 = 484` aggregate bytes. The seller's client reads it from the fixed Nitro verifier address for its module operator, order and wallet (market P2). The wallet keeps the machine of a success and emits `tee.machine` (W6).
```

New

```text
**Event summary.** `deploy.result` contains `order` u64, `wallet` bytes64, `operator` bytes32 (the module operator's account id), `attempt` u64 in 1..=4294967295, `kind` u64 (0 success, 1 failure), `step` u64 (the failure step above, or 4 on success), `code` bytes32 (the zero-padded ASCII failure code, or zeros on success), `machine_id_sha256` bytes32, `image_id_sha256` bytes32, `answer_sha256` bytes32 and `failed_ids`, 4 bytes for each `delete_failures` entry in answer order: the first 4 bytes of SHA-256(`kind ‖ 0x00 ‖ id`), `kind` being the ASCII `machine` or `image` and `id` the exact UTF-8 ID. Resource references are SHA-256 of the exact UTF-8 IDs; an absent ID uses SHA-256 of empty bytes. `answer_sha256` is SHA-256 of the applicable exact signed answer bytes, without the signature (TDA1 or mode 0 TDA2). With its topic, event name and field names the summary is 426 bytes plus 4 per deletion failure, at most 490 bytes for 16, within the event limit of market §3.1 for every ID length. It carries no DeployCert, raw IDs, full deletion list, answer or signature. The verifier still checks the full answer, binding and signature before emitting it; for TDA1 the ordering wallet receives that full checked answer and signature unchanged. On TDA1 success the verifier additionally emits `deploy.success` with `order` u64, `wallet` bytes64, `operator` bytes32, `deploy_cert` bytes220 (the 156-byte signed data followed by the 64-byte certificate signature), and `address`, the certification endpoint's ASCII public IP literal of at most 45 bytes, without scheme, port or brackets. With the verifier's bytes64 address topic, 14-byte event name and 37 field-name bytes, this event uses at most `64 + 14 + 37 + 8 + 64 + 32 + 220 + 45 = 484` aggregate bytes. The seller's client reads it from the fixed Nitro verifier address for its module operator, order and wallet (market P2). The wallet keeps the machine of a success and emits `tee.machine` (W6).
```

### C5.11 T

Old

```text
    /// Activate a console session using the module operator's account credential.
    async fn activate(&self, net: &Origins, profile: &Profile,
                      credential: Zeroizing<Vec<u8>>) -> Result<Session, PluginError>;
```

New

```text
    /// Activate a console session using the module operator's account credential.
    /// Return a daughter tenant commitment only if the authenticated console proves the
    /// stable tenant identity and authority to see all daughter order resources and operations in its scope.
    /// Compute the digest under GOSH Sandbox §4 and Security Protocol S8.3; a daughter-capable profile additionally establishes complete order inventory and pending-operation reconciliation through its actual authenticated provider API.
    async fn activate(&self, net: &Origins, profile: &Profile,
                      credential: Zeroizing<Vec<u8>>) -> Result<(Session, Option<[u8; 32]>), PluginError>;
```

### C5.12 T

Old

```text
- `order`: from the plugin's order request until the console reports the ordered machine provisioned, with SEV-SNP and an eligible public IP. The ordered machine can remain; `machine_id` names it once the order's receipt did.
```

New

```text
- `order`: from the plugin's order request until the console reports the ordered machine provisioned, with SEV-SNP and an eligible public IP on the existing SNP measured-boot UKI path. For a daughter on another admitted platform/artifact path, require the authenticated console to report the required platform and an eligible public IP, and require the selected console profile to support the requested artifact (GOSH Sandbox §3 and Interfaces §4.2). A TDX daughter needs TDX, not SEV-SNP. Check the exact allocation against that platform and path before accepting it; a later measured-image or TLS mismatch follows §22.2. The ordered machine can remain; `machine_id` names it once the order's receipt did.
```

### C6.1 T

Old

```text
**Restart.** The module answers an open order with `restarted` after interruption, so it can resume without a persistent local attempt record. It drains nothing on SIGTERM (section 22). After restart it checks open orders (`TEE_Market.md` D1, D3) for labelled resources whose ID hashes are not named by their prior `deploy.result` resource references; those establish the interrupted attempt's resources. A labelled resource that a prior `deploy.result` names in `failed_ids` is a deletion debt (Deletion result), never a resource of the interrupted attempt; when no other resource remains, the restart answer is `restarted` at step `request` with empty IDs. It answers with code `restarted` at the last step it can establish from the console, then continues with the next attempt (D4). The interrupted attempt number is one more than the highest answered attempt number in that order's `deploy.result` events, or 1 if none; repeated delivery of an answer does not increment it. During startup recovery, if no labelled resource establishes an unanswered attempt, the restart answer is `restarted` at step `request` with empty `machine_id` and `image_id`. No persistent local attempt record is kept: an interrupted attempt with no such resource cannot be distinguished from an open order not yet started, and both follow this request-step rule. This fallback applies to open orders recovered at startup, not to newly queued orders during uninterrupted operation. An order with a success result receives no new deployment answer; already answered attempts are not answered again.
```

New

````text
**Restart.** Apply M D3 before answering an interrupted open order. An unknown original may keep the paid order pending indefinitely; withhold `restarted`, a replacement attempt and a new funded send until authenticated reconciliation permits them. After reconciliation, the module can resume without a persistent local attempt record. It drains nothing on SIGTERM (section 22). After restart it checks open orders (`TEE_Market.md` D1, D3) for labelled resources whose ID hashes are not named by their prior `deploy.result` resource references; those establish the interrupted attempt's resources. A labelled resource that a prior `deploy.result` names in `failed_ids` is a deletion debt (Deletion result), never a resource of the interrupted attempt. Once D3 permits, it answers with code `restarted` at the last step it can establish from the console, then continues with the next attempt subject to D4. The interrupted attempt number is one more than the highest answered attempt number in that order's `deploy.result` events, or 1 if none; repeated delivery of an answer does not increment it. During startup recovery, if no labelled resource establishes an unanswered attempt, the restart answer is `restarted` at step `request` with empty `machine_id` and `image_id`. No persistent local attempt record is kept: an interrupted attempt with no such resource cannot be distinguished from an open order not yet started, and both follow this request-step rule. This fallback applies to open orders recovered at startup, not to newly queued orders during uninterrupted operation. An order with a success result receives no new deployment answer; already answered attempts are not answered again.

**Signed daughter delivery and recheck.** Use the TDA1 layout with magic `TDA2` and insert, after `attempt`, these fields in order: full order contract address (64), provider number (u16 big-endian), daughter release id (32), R2 module generation (u64 big-endian), mode (u8: 0 delivery or 1 recheck), original delivery answer SHA-256 (32), Boot SHA-256 (32). The original delivery hash is zero in mode 0. The Boot hash is zero exactly in a failed mode 0 delivery; mode 1 is success only, uses attempt 1 and names the exact original successful mode 0 answer hash certified by the code contract and recorded by R7. Both modes use the actual paid order number. The checked Boot commits the live SPKI, exact placement, profile, release and endpoint under GOSH Sandbox §§3–4. The module signs the SHA-256 of the whole record with Ed25519. Keep the TDA1 DeployCert, machine, image and address fields. Mode 0 drives D1–D4 subject to daughter-only D5. Verify the exact paid R2 generation before signing; only the serving generation can start a new daughter delivery. A successor recovers an original certified result unchanged under V12. Recheck mode 1 updates current certified lineage. Obtain the checked body and signature from the proved Nitro input using the certification message linkage for mode 0 and the event digest for mode 1. Miners keep TDA1.

**Daughter console scope.** Obtain the frozen `tenant_sha256` from the proved R2 order. Before any console work on the order, including recovery, recheck and use of a replacement session, the admitted plugin verifies through the authenticated provider console that the active session covers the same stable account or tenant and every resource and outstanding operation of the order. Compare the digest of the provider-authenticated identifier under GOSH Sandbox §4. Use that verified session for creation, inspection, recheck, recovery and disposal. Withhold new daughter orders on a route that cannot establish this proof. A missing or mismatched identity or incomplete scope leaves recovery pending without certification of absence. A rotated credential can qualify again for the same tenant. Retain the commitment in R2, with no sealed module state.

**Deletion after the funded order ended.** When D5 proves the funded order CLOSED or past its paid end, delete the machine, its ephemeral disks and every image of that R2 order under Daughter console scope, after every outstanding operation of the order reached a terminal provider result, or one hour after the module first found an operation without one. Elapsed time is not absence: after that hour the order stays due at `DEPLOY_RETRY`, a resource that appears later is deleted, and no TDD1 confirms absence. A restart starts a new hour. A failed or unconfirmed deletion stays due at `DEPLOY_RETRY`. No TDA2 or TDD1 answer follows from this deletion alone.

**Signed daughter disposal.** Prove the exact R7 deletion request, its immutable case (the authenticated open-order release for a recorded delivery, or the original wallet's accepted undelivered disposition), paid order and original wallet, and verify the session under Daughter console scope. For a recorded delivery reconcile the frozen delivery answer and its exact order-labelled machine and image. For a request frozen before recorded delivery, reconcile every outstanding console operation and resource for the same order, including any resources identified by a Nitro answer that did not become recorded delivery. Confirm exact machine and ephemeral-disk absence across restart before success. Sign SHA-256 of these exact bytes with the current W4-registered module key, and send through `deploy_answer`:

```text
"TDD1" || module_pubkey[32] || module_release_id[32] || module_generation:u64be ||
order_contract[64] || ordering_wallet[64] || order:u64be || provider:u16be ||
daughter_release_id[32] || delivery_answer_sha256[32] ||
machine_id_sha256[32] || image_id_sha256[32] || outcome:u8
```

Outcome 0 means confirmed absence; 1 means `provider_error` with cleanup outstanding; 2 means confirmed absence for an undelivered order whose daughter release has effectively retired under K3. For the undelivered case the three hashes after the release id are zero and the signed statement covers all resources of that exact order. For a recorded delivery they equal the original answer and resource hashes, and outcome 2 is invalid. When choosing outcome 0 or 2 for an undelivered case, verify K3 through the finalized cleanup checkpoint at issuance. Use outcome 2 if retirement is effective there, otherwise use outcome 0. Bind the signing module's serving generation verified at the finalized cleanup checkpoint. A serving successor of the same operator may establish cleanup for an original frozen R7 request. Cleanup after D1 turnover supplies no new delivery authority and changes no rollover refund already booked at R7. Only matching fixed-Nitro confirmation of outcome 0 or 2 completes R7. If the original successful disposal notification refused, the currently authorized module uses the V12 historical relay after verifying the finalized original accepted Nitro result, the unchanged R7 request and proved refusal. Use the authenticated original disposition on relay. Missing or conflicting history leaves the operation pending. Disposal cannot update W6, answer a deployment attempt or authorize recheck.
````

### C7.1 T

Old

```text
`GET`: response 200 is an envelope (§12.1) with the receipt (§12.2). If the request is still running, the method waits for it to finish. This happens when the parser, after the end of the response, still contacts the provider (§10.6, step 12). The receipt is visible only to the seller program that made the request. A receipt is kept, and each read gives the same envelope, until its seller program deletes it: `DELETE` answers 200 `{}`. The seller program deletes it after a read with a complete answer, once it has kept the certificate that it sends for the request (`TEE_Market.md` P11). A read that ends without a complete answer, for example on a broken connection or a cut body, is repeated at the seller program's next read of its event view (`TEE_Market.md` P10). A probe receipt (§10.9), which has no seller program, is kept until the next probe of its model ends, and its `DELETE` gives `404`. If there is no receipt, or it belongs to another seller program: `404`.
```

New

```text
`GET`: response 200 is an envelope (§12.1) with the receipt (§12.2). If the request is still running, the method waits for it to finish. This happens when the parser, after the end of the response, still contacts the provider (§10.6, step 12). The receipt is visible only to the seller program that made the request. A receipt is kept, and each read gives the same envelope, until its seller program deletes it: `DELETE` answers 200 `{}`. The seller program deletes it after a read with a complete answer, once it has kept the certificate that it sends for the request (`TEE_Market.md` P11). A read that ends without a complete answer, for example on a broken connection or a cut body, is repeated at the seller program's next read of its event view (`TEE_Market.md` P10). A probe receipt (§10.9), which has no seller program, is kept until the next probe of its model ends, and its `DELETE` gives `404`. If there is no receipt, or it belongs to another seller program: `404`.

**Secure Inference qualification.** Accept `POST /v1/sandbox/qualify` only from the measured inference seller program on its authenticated tool socket. Use the full-release exact interface in X6; do not advertise a TEE offer without verified evidence. The seller verifies the exact X6 Tee-Evidence-Sig route/body/connection authentication (not reusable G2) and the exact deal, book, provider and model against its proved deal terms. It passes the original request, selected profile id, network, seller wallet and verified registration digest, and the leaf SPKI digest of the actual handover-pinned seller TLS connection. The core checks the caller’s profile and model access and the seller SPKI against that tool’s manifest binding. Invoke the approved plugin under §11.2 using the challenge and the selected profile, credential session and model. The core derives the upstream session and evidence digests, builds the canonical Qualification, signs its SHA-256 with its registered miner key and returns the exact binding, signature and evidence. Retain the binding under that tool with the same upstream connection for §10.6. Return `503 not_ready` if the evidence or either required binding cannot be established. Keep receipts under this section and M P11; every TEE-flagged deal requires the exact original native and protected request evidence under X6. The existing private tool receipt GET returns the X6 complete package or exact native receipt envelope with incomplete protected status; extract original TMU3 from that envelope. Perform ordinary P11/P12 independently. Retain complete original package before DELETE; use the bounded HTTP read and exact acknowledgement under X6.2.
```

### C7.2 T

Old

```text
6. Send `Prepared::request` with the core client (§11.4). If the error happened before the response headers, return `502 provider_error` or `504 provider_timeout` with the header `Miner-Request-Id` and the same body with a certificate of `status = 4`; the receipt gets `http_status: null`. The first poll that can submit the prepared provider request is ordered with generation retirement: if the generation retires first, the miner starts no submission. A stop already observable when the competing futures are polled takes precedence over sending. An external operation already submitted before retirement may finish externally; its old-generation result remains subject to the retirement delivery rules.
```

New

```text
6. Send `Prepared::request` with the core client (§11.4). If the error happened before the response headers, return `502 provider_error` or `504 provider_timeout` with the header `Miner-Request-Id` and the same body with a certificate of `status = 4`; the receipt gets `http_status: null`. The first poll that can submit the prepared provider request is ordered with generation retirement: if the generation retires first, the miner starts no submission. A stop already observable when the competing futures are polled takes precedence over sending. An external operation already submitted before retirement may finish externally; its old-generation result remains subject to the retirement delivery rules.

   **Qualified inference.** The measured seller program passes the accepted `Tee-Qualification` digest and authenticated exact `Tee-Native-Request` U64 and the checked current `Tee-Admission` on its trusted `/v1/infer` request; core recomputes G1 and retains the actual (deal,n,core_request_id) mapping under X6 after checking the deal authentication, deal scope and the same seller-side TLS connection under the secure-inference behavioral rules of GOSH Sandbox §5. This protected path is required for every TEE-flagged offer under X6. The core retains the verified binding with the exact profile, provider model, provider generation and core-owned live `Origins` connection used to obtain the original evidence in the qualification exchange. For a qualified call, match the digest, calling tool, generation and prepared origin and model, and atomically pin that exact connection against replacement at the first transport write. Retain the evidence identity and authenticated effective reference policy, collateral intervals and critical cutoffs with the connection. Immediately before private bytes can leave each trusted boundary, check that chain time/P13 and current policy establish validity on the pinned channel for this request and every actual plaintext-processing stage. Withhold on uncertainty and refresh qualification in the background. After observed invalidation suppress subsequent private writes and undelivered responses, including an in-flight reply. Bytes already handed off cannot be recalled. Use it for the whole request without redirect, retry, pool reselection or reconnect. Refuse with `503 not_ready` before dispatch if the binding is absent, mismatches, has retired or is no longer usable. Guard preparation and auxiliary calls as well: no inference body or derived prompt bytes may be sent by preparation or any alternate path. Profiles without this capability cannot serve the secure path. Ordinary inference follows step 6 above.
```

### C7.3 T

Old

````text
    /// The fixed body of the channel probe (§10.9) in the provider's native format,
    /// with the output token limit of §17 in the format's native field.
    fn probe_body(&self) -> serde_json::Value;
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
| `probe_body` | the channel probe after `activate` (§10.9) | the probe body for each model of the profile |
````

New

````text
    /// Verify live upstream evidence for the challenge and model. Return the original
    /// evidence and live channel binding descriptor, in that order.
    async fn qualify(&self, _net: &Origins, _profile: &Profile, _session: &Session,
                     _model: &ModelEntry, _challenge: &[u8])
                     -> Result<Option<(Bytes, Bytes)>, PluginError> { Ok(None) }

    /// The fixed body of the channel probe (§10.9) in the provider's native format,
    /// with the output token limit of §17 in the format's native field.
    fn probe_body(&self) -> serde_json::Value;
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
| `probe_body` | the channel probe after `activate` (§10.9) | the probe body for each model of the profile |
| `qualify` | Authorized `POST /v1/sandbox/qualify` (required for TEE-flagged offers under X6) | Signs the typed binding and retains the connection on success; otherwise `503 not_ready` |

**Qualification.** The core passes the selected profile, active credential session, exact model and decoded buyer challenge to the approved plugin. For this call, scope `Origins` to one core-owned live connection to the permitted upstream chosen by the plugin. The first send selects the profile origin and host and binds the scope to the actual transport connection. Further sends in this scope use that connection. A different origin or host, redirect, retry or replacement fails the qualification. The plugin verifies the original provider evidence for that challenge and model and its binding to that live channel. Return the verified evidence bytes and the exact live channel binding descriptor defined by the plugin canon. The core takes the connection from its own `Origins` scope, derives the digests from the returned bytes, and retains that same connection with the binding and provider generation for §10.6. Refuse a missing, retired or unusable connection, absent or failed verification or a plugin returning `None` with `503 not_ready`. The qualification call carries no prompt or derived prompt bytes.
````

### C8.1 M

Old

```text
| 1003 | `not_active` | book, stream contract, wallet | the registration of the seller, or of the deployment module, is absent or expired |
```

New

```text
| 1003 | `not_active` | book, stream contract, wallet, sandbox service and lease where applicable | the registration of the seller, or of the deployment module, is absent or expired; sandbox W4 delivery has no required unexpired W3 registration |
```

### C8.2 M

Old

```text
| 1004 | `full` | verifier contracts, book, parameters contract, order contract, contract with the deployer and miner code | no room in the contract's bounded state |
```

New

```text
| 1004 | `full` | verifier contracts, book, parameters contract, order contract, contract with the deployer and miner code, sandbox service and lease where applicable | no room in the contract's bounded state; sandbox state has no room under AVM state limits |
```

### C8.3 M

Old

```text
| 1005 | `not_ready` | book | a value the call needs has not arrived yet (`market`, N2) |
```

New

```text
| 1005 | `not_ready` | book, order contract (R2, R3, R7), contract with the deployer and miner code (K3), sandbox service and lease where applicable | a value the call needs has not arrived yet (`market`, N2); an authorized compatible daughter selection, initialization or release binding is unestablished, the purchased module generation has not ended or K3 still holds an eligible certification, or a required daughter delivery, release, refund, sandbox init, delivery or endorsement has not committed |
```

### C8.4 M

Old

```text
| 1006 | `closed` | stream contract, book | the request number is used, the deal is closing or done, it has no handover, or the book holds no money of a failed deploy for it |
```

New

```text
| 1006 | `closed` | stream contract, book, order contract (R3/R7), contract with the deployer and miner code (K3), sandbox service and lease | the request number is used, the deal is closing or done, it has no handover, or the book holds no money of a failed deploy for it. A K3 delivery certification is past its retirement or serving-generation cutoff. An assigned order number has no pending daughter refund under R3. The R7 or sandbox operation is expired, terminal, already consumed or inapplicable because the actual individual Terms do not request that feature |
```

### C8.5 M

Old

```text
| 1007 | `not_covered` | book, wallet | the deal's money does not cover the fee and the worst-case request, or an offer's funds hold less than one handover fee (book); the balance does not cover a signed `send` (wallet, W5) |
```

New

```text
| 1007 | `not_covered` | book, wallet, order contract (R3), sandbox service and lease where applicable | the deal's money does not cover the fee and the worst-case request, or an offer's funds hold less than one handover fee (book); the balance does not cover a signed `send` (wallet, W5); attached value or an applicable sandbox or daughter-refund funding or operating reserve is insufficient |
```

### C8.6 M

Old

```text
| 1302 | `terms_changed` | book | the offer's prices or context differ from the order |
```

New

```text
| 1302 | `terms_changed` | book, sandbox service and lease where applicable | the offer's prices or context differ from the order; immutable order terms no longer match |
```

### C8.7 M

Old

```text
| 1401 | `bad_cert` | stream contract | the TMU3 certificate fails S2 or S4 |
```

New

```text
| 1401 | `bad_cert` | stream contract, sandbox service and lease where applicable | the TMU3 certificate fails S2 or S4; an SBC3 signature, kind, scope, subject, time binding or committed preimage fails GOSH Sandbox §§4–6; a covered-order signature fails verification under the accepted daughter accounting key under GOSH Sandbox §6 |
```

### C8.8 M

Old

```text
| 401 | `bad_signature` | miner, seller program, module | invalid operator, owner or buyer signature |
```

New

```text
| 401 | `bad_signature` | miner, seller program, module | invalid operator, owner, buyer or sandbox assignment co-signature |
```

### C9.1 M

Old

```text
| 13 | seller wallet -> stream contract | `invoice` | The seller wallet is paid for the tokens of request `n`; the rest of the money stays in the deal. | TMU3 |
```

New

```text
| 13 | seller wallet -> stream contract | `invoice` | The seller wallet is paid for the tokens of request `n`; the rest of the money stays in the deal. | TMU3 |
| 13 | seller wallet -> canonical open Sandbox Order Contract | `invoice` | Stamps the accepted W3 record using W4 and applies LEASE_DELIVERED at the open order (GOSH Sandbox §§4–5). | SBC3 |
```

### C9.2 M

Old

```text
  | `invoice` (#13) | `stream.invoice` | `registration`, `n` (u64), `cert` |
```

New

```text
  | `invoice` (#13) | `stream.invoice` | `registration`, `n` (u64), `cert` (TMU3 for a stream, SBC3 only for the canonical open Sandbox Order Contract under GOSH Sandbox §4: same fixed certificate length, followed by the canonical Delivery opening as one length-prefixed bytes field; kind 2 is retired and refused) |
```

### C9.3 M

Old

```text
  over anything the caller put there; a body too short for them is refused with `malformed`. `send` with method `tee.deploy_answer` is refused unless the wallet stores
  `module`, else `not_active`; the wallet itself writes `module` into the first 72 bytes of the body (V10), over
  anything the caller put there; a body shorter than 72 bytes is refused with `malformed`.
```

New

```text
  over anything the caller put there; a body too short for them is refused with `malformed`. `send` with method `tee.deploy_answer` is refused unless the wallet stores
  `module`, else `not_active`; the wallet itself writes `module` into the first 72 bytes of the body (V10), over
  anything the caller put there; a body shorter than 72 bytes is refused with `malformed`.

  For an independent canonical open GOSH Sandbox Order Contract, the seller program may use the same `stream.invoice` selector and body slots to carry SBC3. W4 overwrites the same 113 registration bytes and performs the same wallet-side Boosts maintenance from the seller's funds. G12's `n` is zero and the 187 SBC3 certificate bytes follow it. Append the exact canonical public Delivery opening as one u32le-length-prefixed bytes field inside the existing outer ABI bytes value; kind 2 is retired and refused. The wallet verifies the outer length and stamps only the registration, preserving all other bytes. The order verifies SHA-256 of that opening against the certificate, checks the exact terms/scope/registration and canonical endpoint, and commits the Delivery digest in the event together with the one rental payment intent. Readers obtain the endpoint from the linked signed opening. The order derives the canonical seller wallet from SBC3's auxiliary seller public key and its pinned K1 inputs, and compares the full actual internal sender. The first accepted LEASE_DELIVERED fixes that seller, time and the full rental payment. Kind 2 is refused. The sandbox destination validates only SBC3 and its scoped purpose; the stream contract retains TMU3/S2 semantics. The wallet does not route or authorize sandbox certificates from their body.
```

### C10.1 M

Old

```text
| `deploy.success` | Nitro verifier contract | `order`, `wallet`, `operator`, `deploy_cert`, `address` (V10, T §22.6); the seller's client reads the endpoint |
```

New

```text
| `deploy.success` | Nitro verifier contract | `order`, `wallet`, `operator`, `deploy_cert`, `address` (V10, T §22.6); the seller's client reads the endpoint |
| `deploy.daughter.ordered` | order contract | `order,wallet,provider,release_id,service,module_release_id,module_generation` (R2; exact provider name and price are in linked `deploy.order`) |
| `deploy.daughter.delivered` | contract with the deployer and miner code | `answer_sha256` (K3; use the proved originating Nitro notification to find the exact signed TDA2) |
| `deploy.daughter.rechecked` | Nitro verifier contract | `answer_sha256` (V12; exact signed TDA2 from the proved input) |
| `deploy.daughter.recorded` | order contract | `order,delivery_answer_sha256` (R7) |
| `deploy.daughter.released` | order contract | `order,allocation` (R7) |
| `deploy.delete.order` | order contract | `order,delivery_answer_sha256` (R7; zero for an undelivered order) |
| `deploy.delete.result` | Nitro verifier contract | `answer_sha256,outcome` (V12; exact signed TDD1 from the proved input) |
| `deploy.delete.completed` | order contract | `order,answer_sha256,outcome` (R7) |
| `deploy.daughter.refund_requested` | order contract | `order,module_generation` (R3; request for K3 disposition) |
| `deploy.daughter.refund_authorized` | contract with the deployer and miner code | `order_contract,order,module_generation` (K3; unfulfilled turnover disposition) |
| `deploy.daughter.refund_sent` | order contract | `order,amount` (R3) |
| `deploy.daughter.refund_outcome` | order contract | `order,status,returned` (R3) |
| Historical `tee.daughter_order.forwarded` | Nitro verifier contract | Read only for historical releases; no new governance forwarding event. |
| `tee.daughter_order.admitted` | order contract | `release_id,hosting_profile_sha256,provider_name,service_binding_sha256,module_release_id,module_generation` (R7) |
| `tee.daughter_order.retiring` | order contract | `release_id,retire_at` (R7) |
```

### C10.2 M

Old

```text
- **V12.** Checks a deployment answer against the registration that the module's wallet adds to it and sends it to the
  seller wallet that placed the order, so no other contract has to check a module key; the Nitro verifier contract
  applies it when `deploy_answer` arrives (scenario 4.10). `deploy_answer` (#32) is the registration of W4
  (`operator`, `release_id`, `nitro_epoch`) followed by `{order, wallet, module_pubkey, answer, answer_sig}` (V10): the
  sender is `wallet_address(module_pubkey)` (G9), else `unauthorized`; `answer` has the form of T §22.6, else
  `malformed`; `nitro_epoch` is the current one (K4), `release_id` equals the answer's `module_release_id`, the
  answer names the call's `module_pubkey`, `wallet` and `order`, `answer_sig` passes Ed25519 `verify_strict` under
  `module_pubkey` over the digest of T §22.6, and the `hw_identity` of a success answer's `DeployCert` is not the
  hash of an all-zero `CHIP_ID`, else `bad_answer`. Effect: emit the `deploy.result` summary of V10 derived from the
  checked answer and `operator`, and, on success, the bounded `deploy.success` event of V10, and send to `wallet`
  (#33) `deploy.order.success{order, module_pubkey, answer, answer_sig, hw_identity, nitro_epoch}` for a
  success answer, with the `hw_identity` of its `DeployCert` (T §22) and the current `nitro_epoch`, or
  `deploy.order.failure{order, module_pubkey, answer, answer_sig}` for a failure answer. A recheck answer (D2, T §22)
  has `order = 0` and is checked and sent like any success answer; a failure answer with `order = 0` is `malformed`, because orders count from 1 (R2) and a failed recheck sends nothing (T §22). The contract keeps nothing;
  the deployment module sends each attempt's answer by D2 and D3 and ends each order with one success (D1, D4).
  A result acknowledges a pending answer only when its order, wallet, operator, attempt and
  `answer_sha256` match that exact answer. An answer to an order without a matching `deploy.result` is retried
  unchanged by D3 once registration is active; a recheck answer is sent once (D2).
```

New

```text
- **V12.** Checks a deployment answer against the registration that the module's wallet adds to it and sends it to the
  seller wallet that placed the order, so no other contract has to check a module key; the Nitro verifier contract
   Apply the joined M V12 fresh-answer wire: W4 stamp (operator, release_id, nitro_epoch, 72 bytes), followed by {answer,answer_sig}. Parse the signed TDA1/TDA2/TDD1 once to obtain order, wallet and module_pubkey; verify current W4 epoch/release, strict original signature, exact K1 sender and applicable hardware identity. Only historical relay uses its explicitly distinct current-key field. Effect: emit the deploy.result summary of V10 derived from the
  checked answer and `operator`, and, on success, the bounded `deploy.success` event of V10, and send to `wallet`
  (#33) `deploy.order.success{operator, order, module_pubkey, answer, answer_sig, hw_identity, nitro_epoch}` for a
  success answer, with the `hw_identity` of its `DeployCert` (T §22) and the current `nitro_epoch`, or
  `deploy.order.failure{operator, order, module_pubkey, answer, answer_sig}` for a failure answer. A miner recheck answer (D2, T §22)
  has `order = 0` and is checked and sent like any success answer; a TDA1 failure answer with `order = 0` is `malformed`, because orders count from 1 (R2) and a failed recheck sends nothing (T §22). The contract keeps nothing;
  the deployment module sends each attempt's answer by D2 and D3 and ends each order with one success (D1, D4).
  A result acknowledges a pending answer only when its order, wallet, operator, attempt and
   answer_sha256 match the exact answer. Reconcile the original submission/result/W6 under joined M D3/G11 by original W1 nonce. Do not resend on silence. A proved refusal of one of the three named daughter notifications below after an accepted Nitro answer uses the distinct historical relay, never a new fresh answer or repeated #33/W6. W6 receives W4 authenticated operator and joins ordinary R2 success callback under current M W6; daughter delivery retains separate exact R2/K3/R7 lineage. A recheck answer is sent once. Governance association bypasses Nitro; K3 sends directly to the exact K1 operator Order under X3.
  The authorized compatible Nitro selection and initialization for TDA2, TDD1 and historical relay are established by governance and verified by the measured sender's qualification under Security Protocol S2; V12 reads no foreign state, takes no self-attested readiness flag and has no `not_ready` result. For module registrations in V5, the reported release id must equal SHA-256 of the authenticated document’s PCR0 as in T §22. An admission cannot assign a different release id to that PCR0.
  For new TDA2 or TDD1 answers apply the same current W4 module registration, K1 sender, epoch and strict signature checks. Derive the K1 order contract from the registered operator; use order, wallet and key from the signed answer, not duplicate outer fields. Use the V10 IP encoding and bound. A mode 0 TDA2 emits the ordinary attempt summary and on success sends the existing `deploy.order.success` notification to the original ordering wallet and `miner.order.daughter_delivered{order_contract,order,wallet,provider,release_id,machine_id_sha256,image_id_sha256,delivery_answer_sha256,module_release_id,module_generation,submitting_release_id}` to the contract with the deployer and miner code. Use the G12 JSON ABI and R7 field encodings for all daughter notifications. Take `module_release_id` from the signed answer and `submitting_release_id` from the authenticated W4 registration. In the ordinary path those values agree. On historical relay keep the original answer release and generation and use the current W4 release. Nitro and the code contract request G11 outcomes on their daughter sends, including K3 recording acknowledgements. K3 certifies delivery before R7 can record it. A mode 1 TDA2 uses the original nonzero order and certified delivery hash that the measured module verifies against K3 and R7 history before signing; it sends `deploy.order.success` and emits only `deploy.daughter.rechecked`. The recheck and K3 certification events each carry only the 32-byte answer digest, for 134 aggregate bytes at either name.
  TDD1 emits `deploy.delete.result`. Only outcome 0 or 2 sends `miner.order.confirm_daughter_deletion{order,wallet,provider,release_id,delivery_answer_sha256,machine_id_sha256,image_id_sha256,answer_sha256,outcome,module_release_id,module_generation,submitting_release_id}` to the original order contract. The module verifies the exact R7 request, frozen case and resource lineage under T §22.6 before signing. TDD1 never updates W6.
  To relay a refused notification, reuse the V10 call with the original `answer` and `answer_sig`, the current `module_pubkey` and one optional `relay` field. Under the current operator's authenticated W1/W4 envelope, `relay` is `certify` for a proved original Nitro mode 0 success whose K3 call refused, `record` for the same success with a proved K3 certification pending its R7 acknowledgement, or `dispose` for a proved original Nitro TDD1 outcome 0 or 2 whose R7 call refused. For `record`, prove the outstanding K3 commitment and the finalized refusal of its exact R7 notice. Only the measured, currently admitted module may submit this form. Before signing W1 it verifies the exact original finalized, accepted Nitro transaction, registration and epoch at that transaction, original signature and proved notification outcome, the same operator and immutable order, wallet, case and resource lineage. For `record` it additionally verifies the original K3 certification in finalized K3 execution order, with applicable retirement checked at that execution; for `certify` the new K3 transaction must meet both current K3 cutoffs and the original purchase generation. A successor of a different generation can use only `record` for delivery and must use the exact original K3-certified record. For `dispose` it checks the frozen R7 request, immutable lineage and proved refusal and accepts the authenticated original cleanup disposition. Require the current W4 epoch, registered operator, admitted module release and K1 wallet, and verify the original answer signature under the key in that answer. The current W1 signature covers the historical bytes and relay mode; it does not replace the original signature or digest. A `record` relay marks the existing K3 notification with `relay="record"`; `certify` sends the fresh-certification form. A `dispose` relay repeats only the R7 notification. Reuse the original Nitro attempt or disposal event as the acknowledgement of the answer, and K3/R7 events as acknowledgements of their effects. Never repeat W6, an attempt summary or a Nitro event on historical relay. Keep neither a journal nor per-order lineage at Nitro. Wrong caller uses `unauthorized`; wrong encoding or discriminant uses `malformed`; an invalid registration, epoch, signature or lineage uses `bad_answer`.
```

### C10.3 M

Old

```text
  on success. The resource references are SHA-256 of the exact UTF-8 IDs, including SHA-256
  of empty bytes for an absent ID; `answer_sha256` is SHA-256 of the exact TDA1 answer. Each
```

New

```text
  on success. The resource references are SHA-256 of the exact UTF-8 IDs, including SHA-256
  of empty bytes for an absent ID; `answer_sha256` is defined by T §22.6 over the applicable exact signed answer bytes. Each
```

### C10.4 M

Old

```text
  On success the verifier additionally emits `deploy.success` with `order` u64, `wallet`
  64 bytes, `operator` 32 bytes, `deploy_cert` 220 bytes (the exact DeployCert v1 signed data of 156 bytes followed
  by its 64-byte signature), and `address`, the ASCII public IPv4 or IPv6 literal used to
  certify the miner under T §22, at most 45 bytes, without a scheme, port or brackets.
  `address` is the machine endpoint, distinct from the provider's resource `machine_id`.
  Its topic is the verifier address (§3.1). Its aggregate payload is at most 484 bytes:
  64 topic + 14 event name + 37 field names + 8 order + 64 wallet + 32 operator + 220 certificate + 45 address,
  within the limit of §3.1. All fields are derived from the same checked success
  answer; an invalid address is `malformed`. The seller's client reads this event from the
  fixed Nitro verifier address for the ordering wallet, module operator and order; no
  inbound-message read is needed.
```

New

```text
  On TDA1 success the verifier additionally emits `deploy.success` with `order` u64, `wallet`
  64 bytes, `operator` 32 bytes, `deploy_cert` 220 bytes (the exact DeployCert v1 signed data of 156 bytes followed
  by its 64-byte signature), and `address`, the ASCII public IPv4 or IPv6 literal used to
  certify the miner under T §22, at most 45 bytes, without a scheme, port or brackets.
  `address` is the machine endpoint, distinct from the provider's resource `machine_id`.
  Its topic is the verifier address (§3.1). Its aggregate payload is at most 484 bytes:
  64 topic + 14 event name + 37 field names + 8 order + 64 wallet + 32 operator + 220 certificate + 45 address,
  within the limit of §3.1. All fields are derived from the same checked success
  answer; an invalid address is `malformed`. The seller's client reads this event from the
  fixed Nitro verifier address for the ordering wallet, module operator and order; no
  inbound-message read is needed.
  For TDA2 and TDD1, V12 specifies the events and acknowledgement rules.
```

### C11.1 M

Old

```text
| `tee.release.admitted` | contract with the deployer and miner code | `release_id`, `platform` (`snp`, `tdx` or `nitro`), `measurements_sha256` (the SHA-256 of the exact `measurements` bytes of that release's `admit`, K3); one event per admitted release |
```

New

```text
| `tee.release.admitted` | contract with the deployer and miner code | `release_id`, `platform` (`snp`, `tdx` or `nitro`), `measurements_sha256` (the SHA-256 of the exact `measurements` bytes of that release's `admit`, K3); one event per admitted release |
| `tee.daughter_release.admitted` | contract with the deployer and miner code | `release_id,platform,manifest_sha256,vlek_miner_release` (K3, omit VLEK field if inapplicable) |
| `tee.daughter_release.retiring` | contract with the deployer and miner code | `release_id,retire_at` (K3) |
| `tee.daughter_order.allowed` | contract with the deployer and miner code | `release_id,operator,hosting_profile_sha256,provider_name,service_binding_sha256,module_release_id,module_generation` (K3) |
```

### C11.2 M

Old

```text
- **What it is:** The contract with the deployer and miner code is the list of admitted releases of the deployment module and the miner, with their measurements.
```

New

```text
- **What it is:** The contract with the deployer and miner code is the list of admitted releases of the deployment module and the miner, with their measurements. It keeps daughter releases separately under K3.
```

### C11.3 M

Old

```text
- **Why it exists:** It is the one place where GOSH admits a release, so every verifier contract accepts exactly the admitted code.
```

New

```text
- **Why it exists:** It is the one place where GOSH admits a release, so every verifier contract accepts exactly the admitted code. Daughter admission is consumed by GOSH Sandbox placement verifiers only.
```

### C11.4 M

Old

```text
- **What it stores:** Each admitted release with its code hash and measurements: `snapshot_hash`, `module_release_id`, `miner_releases`, `csp_ids`; and `code_locked` (K4).
```

New

```text
- **What it stores:** Each admitted release with its code hash and measurements: `snapshot_hash`, `module_release_id`, `miner_releases`, `csp_ids`; and `code_locked` (K4). It also holds K3 daughter manifests, retirements and authorized order contract associations, the current D1 module generation and a digest for each daughter certification awaiting R7 disposition.
```

### C11.5 M

Old

```text
- **Contract with the deployer and miner code.** The list of admitted releases of the deployment
  module and the miner, with their measurements. When a release is added, it tells the verifier
  contracts which measurements they may accept.
```

New

```text
- **Contract with the deployer and miner code.** The list of admitted releases of the deployment
  module and the miner, with their measurements. When a release is added, it tells the verifier
  contracts which measurements they may accept. It also publishes separate daughter releases and certifies module daughter deliveries under K3.
```

### C11.6 M

Old

```text
  An `add` or a `retire` that finds no room in the state for what it
  stores is refused with `full`. Codes (§3.2): `unauthorized`, `malformed`, `full`.
```

New

```text
  An `add` or a `retire` that finds no room in the state for what it
  stores is refused with `full`. Codes (§3.2): `unauthorized`, `malformed`, `full`.

  For daughters keep a distinct immutable release map. Only the GOSH multisig may call `code_store.add_daughter{release_id,platform,manifest_sha256,manifest,network_release,vlek_miner_release?}`, `code_store.retire_daughter{release_id,retire_at}` or `code_store.allow_daughter_order{release_id,operator,service_binding_sha256,hosting_profile_sha256,module_release_id,module_generation}`. A release id and a measured image identity belong to exactly one class. The manifest and its NetworkRelease opening are exactly GOSH Sandbox Interfaces §3; it commits platform, accepted measurements, pinned artifacts and supported profiles. A VLEK-capable release must designate one admitted SNP miner release in the call and manifest. K3 checks its own release map only; the measured parent, daughter and SDK independently verify the fixed SNP verifier's effective V2 CSP entry under Security Protocol S2. Admission emits `tee.daughter_release.admitted`; retirement records and emits `tee.daughter_release.retiring` and sends the same scheduled time to every associated K1 order contract. Do not authorize another operator after scheduling retirement. Allowing an operator requires the authorized compatible K3 implementation and initialization, else `not_ready`. Freeze the exact ServiceBinding and hosting-profile digest for each `(daughter release, operator, hosting_profile_sha256)` association under X3. Governance authorizes the exact qualified module release and generation as in X3; K3 verifies both against its serving pair before installing or sending an association. Repeat only the original authorized association; a changed serving pair requires its own qualification and authorization. A different binding requires another admitted daughter release. Include the current serving module release and generation, exact hosting_profile_sha256 and authenticated provider_name in the notification under X3. It emits `tee.daughter_order.allowed` with the binding digest and sends `miner.order.admit_daughter` directly to the operator’s K1 order contract under X3. No other approval installs that commitment. Never send daughter measurements to a miner verifier. The governance qualification and measured off-chain actors verify actual operator deployability under Security Protocol S2/S7; K3 does not inspect a console. Cover delivery of each governance message through the G11 reported outcome; modules and sandbox verifiers always enforce the effective release retirement from the code contract even if the order-contract notification is delayed. Missing or unknown fields and releases use `malformed`, wrong authority `unauthorized`, capacity refusal `full`. Use G12 JSON ABI bytes and V10 field encodings. Use the AVM output limits and K3 continuation mechanism for retirement fan-out if required.
  Derive the serving module generation by incrementing a u64 from zero on each K3 publication that first names or changes the D1 serving module release. Record the release and generation, with that publication's `adapter_digests`, atomically with `tee.release.added`; readers derive the same generation by counting these changes in finalized K3 execution order. Reannouncing the same image without an intervening release leaves the generation unchanged. The checks below use K3 execution order, even in the same block.
  The `miner.order.daughter_delivered` selector at this contract accepts ordinary notifications only from the fixed Nitro verifier under V12. Require the authorized compatible K3 implementation and initialization, else `not_ready`. Verify daughter admission for the exact release id. Use the authenticated K1 order contract derived by Nitro from the operator. For a fresh notification require the original and submitting module releases and the original generation to equal the current K3 serving pair. Refuse when the governing retirement has already committed at K3 and `chain_now >= retire_at`. Use the execution order on this account, including when certification and retirement scheduling share a block time. At first certification store the digest of the exact certified fields keyed by full K1 order-contract address, order and module generation. Use SHA-256 of the canonical Sandbox JSON object containing all fields of the forwarded notification below except `submitting_release_id`, using the exact typed conversion in GOSH Sandbox Interfaces §§1–2. Emit `deploy.daughter.delivered` and forward `{order,wallet,provider,release_id,machine_id_sha256,image_id_sha256,delivery_answer_sha256,module_release_id,module_generation,submitting_release_id}` by the same selector to R7. An identical fresh notification while pending has no effect. Refuse conflicting digests. Use `full` if there is no room for the pending record. The certification transaction is the delivery cutoff for settling a daughter order; W6 alone supplies no such authority. A V12 `record` relay must match the locally retained certification digest and the current submitting module release. Forward the same delivery fields without a second certification event. Verify and discard the pending commitment only on the matching R7 receipt through the G11 callback handler. The original event identifies the delivery proof if R7 refused the notice and the module relays it after retirement. Use `unauthorized` for the wrong sender, `malformed` for invalid fields or an unknown daughter release and `closed` after the applicable cutoff. No later generation can certify a fresh result for this purchase.
  Reuse `miner.order.transfer{order,module_generation}` at K3 for a zero-principal R3 turnover request from an associated fixed K1 order account only. Require the authorized compatible K3 selection and initialization. Read the frozen purchase generation supplied by that account. Each sender uses the existing native G6 cost rules. When the generation is older than the serving generation and has no pending certification for that exact order contract and order, send `miner.order.transfer{order,module_generation}` with zero principal back to that account and emit `deploy.daughter.refund_authorized`. Otherwise return `not_ready`. A certification of that generation cannot be created after this authorization. If a certification is pending, only its original recording or the original R7 disposal fence can resolve it. Use G11 on the reply. The notice transfers no price and never changes an order or recipient at K3.
```

### C11.7 M

Old

```text
  `lock_code{}` (#41) only from the GOSH multisig, else `unauthorized`, ends this for the contract that receives it: it sets
  `code_locked`, which `init` leaves unset, and emits `tee.code.locked{selected_code_id}` with the code that stays. Nothing
  clears it, and a repeated call changes nothing. From then on that contract takes no fix and no policy change, so GOSH
  locks the three verifier contracts together. Every version keeps this rule; one that does not can only come in before the lock.
```

New

```text
  `lock_code{}` (#41) only from the GOSH multisig, else `unauthorized`, ends this for the contract that receives it: it sets
  `code_locked`, which `init` leaves unset, and emits `tee.code.locked{selected_code_id}` with the code that stays. Nothing
  clears it, and a repeated call changes nothing. From then on that contract takes no fix and no policy change, so GOSH
  locks the three verifier contracts together. Every version keeps this rule; one that does not can only come in before the lock.
  Before admitting module daughters verify authorized compatible selected code at K3, each affected order contract and the three verifiers. Authenticate the direct K3 → R7 governance binding and separate Nitro certification. Admission, payment, delivery, recheck, disposal and turnover require no invocation or history of `lock_code`. Authorized upgrades preserve in-flight obligations, fixed recipients, original admission and disposition lineage. Require the measured governance and off-chain consumers to establish compatible initialization and finalized selection history under Security Protocol S2; a contract checks only its local state and authenticated messages. Initialize an authorized migration's serving pair by replaying the original K3 release entries in their committed order. Refuse ambiguous or incomplete history. Each selection active since K1 init must preserve V5 and W3 module-registration provenance, and any selection that supports daughter notifications must enforce authenticated sender, release, generation and binding checks before emitting them. An unknown or incompatible earlier selection makes this deployment ineligible for module daughter orders.
```

### C12.1 M

Old

```text
### 4.10 A seller orders a machine
```

New

```text
### 4.10 A seller orders a machine

The dedicated ordering wallet pays for an admitted daughter using the canonical service seller's signed order intent after authorized compatible selection and authenticated binding installation under K3, V12 and R7, with the serving module release fixed in the signed purchase (R2). The buyer deploys a funded Sandbox order naming the selected seller, which discovers it under GOSH Sandbox §2. The module independently verifies the current authenticated funded buyer order and the matching selected seller before provider mutation. The parent authenticates K3 certification of TDA2, its accepted `deploy.result` and R7 recorded delivery, verifies the exact prepared Session, and submits measured delivery with its signed public Delivery opening. The selected seller's committed delivery fixes the paid interval, Delivery digest and rent atomically. Read the public endpoint from the signed linked opening. No customer confirmation or delivery deadline. The exact order named in R2 sends the R7 release after CLOSED under GOSH Sandbox §5. The original wallet orders exact cleanup, and R7 accepts the matching Nitro outcome. Before R7 has recorded delivery the original wallet may request the same undelivered disposition without buyer-order release; recording and that request are mutually exclusive. Only a delivery certified before effective retirement and recorded before a disposal request credits the operator on delivery. Confirmed retired undelivered cleanup credits the held price to the original ordering wallet under R3 and R7. The miner sequence below is unchanged.
```

### C12.2 M

Old

```text
| 30 | seller wallet -> order contract, with money |
```

New

```text
| 30 | ordering wallet -> order contract, with money |
```

### C12.3 M

Old

```text
| 33 | Nitro verifier contract -> seller wallet that placed the order | `deploy.order.success` or `deploy.order.failure` | The seller wallet receives the checked answer: `deploy.order.success` with the `DeployCert` ends the order, and the wallet keeps its machine (W6); `deploy.order.failure` reports one failed attempt with its step and console IDs, and the order stays open. | answer |
```

New

```text
| 33 | Nitro verifier contract -> the wallet that placed the order | `deploy.order.success` or `deploy.order.failure` | The ordering wallet receives the checked answer. `deploy.order.success` with `DeployCert` ends the miner order, and the wallet keeps its machine (W6). R7 records daughter delivery separately. `deploy.order.failure` reports one failed attempt with its step and console IDs, and the order stays open. | answer |
```

### C12.4 M

Old

```text
**Order contract (`miner.order`).** One per module operator. It takes a seller's order for a machine with its
  miner, against a price in SHELL that its module operator sets, and publishes the order for that operator's
  deployment module.
```

New

```text
**Order contract (`miner.order`).** One per module operator. It takes an order for a machine with an admitted miner or daughter release, against a price in SHELL that its module operator sets, and publishes the order for that operator's deployment module.
```

### C12.5 M

Old

```text
A seller wallet's `order` call to a module operator's order contract: one machine with one miner release at one hosting provider.
```

New

```text
An ordering wallet's `order` call to a module operator's order contract for one machine with one admitted miner or daughter release at one hosting provider. A daughter order includes the seller’s authorization for that service, exact independent open order and dedicated ordering wallet under R2.
```

### C13.1 M

Old

```text
- **What it is:** GOSH's program, run by a module operator, that orders a machine for a seller at a hosting provider and certifies it.
```

New

```text
- **What it is:** GOSH's program, run by a module operator, that orders a machine for a seller at a hosting provider and certifies it, and handles delivery of daughters for funded orders and their ordered deletion.
```

### C13.2 M

Old

```text
- **What it reads:** The `deploy.order` events of its module operator's order contract, the `deploy.result`, `tee.verifier.times` and `nitro` `tee.policy`
  events of the Nitro verifier contract, `tee.release.added` of the
  contract with the deployer and miner code and `tee.module.active` of its own wallet (D1).
```

New

```text
- **What it reads:** The `deploy.order` events of its module operator's order contract, the `deploy.result`, `tee.verifier.times` and `nitro` `tee.policy`
  events of the Nitro verifier contract, `tee.release.added` of the
  contract with the deployer and miner code and `tee.module.active` of its own wallet (D1). For current K4 use the joined M D1/K4 successful selection and authenticated opening, not a second announcement; historical tee.policy is read only for historical selections. The daughter worker also authenticates the R7 release, signed answer and deletion outcome from their fixed emitters.
```

### C13.3 M

Old

```text
  the bounded list (T §22.6). Each attempt is numbered in
  its answer (T §22.6).
```

New

```text
  the bounded list (T §22.6). Each attempt is numbered in
  its answer (T §22.6).

- **D5.** Serve admitted daughter orders for their exact funded orders and their selected sellers. Before starting any new provisioning attempt (creation or reuse, not disposal/recheck) independently prove current order eligibility under GOSH Sandbox §2 and T §22. Do not rely on the seller's wallet signature as proof of the measured check. Follow D1 on serving release turnover. Before publishing a replacement under K3, identify outstanding daughter cleanup from finalized R2 and R7 history. Verify that the measured successor preserves the original console protocol, plugin and account selection for each outstanding route. To drop a route, first remove it from new R1 orders and keep it closed to new orders. Prove finalized R7 cleanup of every affected order before publishing without that route. At execution each operator supplies access to the tenant frozen at R2. If the plugin cannot verify the active session’s tenant and order scope under T §22.6, its order stays pending without certified absence; publish the compatible successor for other operators. Start or finish fresh daughter delivery only in the serving generation fixed by R2. The successor verifies the finalized R2 order and may relay only the exact original delivery already certified by K3, with its original proceeds recipient. An unfulfilled order from an ended generation uses the fixed ordering wallet's K3-authorized R3 refund, including an order accepted against an earlier in-flight R2 intent. Keep cleanup separate and follow the original R7 order and wallet. Check effective retirement from the code contract before starting attempts or sending fresh delivery under V12. The code contract certifies a verifiable pre-retirement delivery under K3; R7 records it before the parent may certify delivery of the lease. If a release retires without such certification, the module stops delivery. Once the authenticated finalized history of the exact funded order fixed at R2 proves that order CLOSED, or its chain time has reached the paid end of its committed Delivery, the module itself deletes every provider resource of that R2 order under T §22.6: it needs no R5 release, no R7 deletion request and no seller, parent or customer action. It starts no new attempt for that order and deletes only after it has reconciled the outstanding console operations; an absent or unknown proof, a PENDING order and an ACTIVE order before its paid end never permit it. After a restart it derives the same duty from the same history. This deletion creates no R7 disposition, refund or signed answer and releases no seller capacity, except that the seller no longer counts the rental of an order that cannot pay its own storage rent after the paid end (GOSH Sandbox §1); the disposal below stays as it is, and the module answers a later R7 request after it confirms the absence again. The parent or seller obtains the exact named order's committed R7 release after CLOSED and submits disposal through the original ordering wallet under GOSH Sandbox §5. For a module delivery not yet recorded in R7 the original wallet may instead request the existing undelivered disposition directly, including after retirement or a definitively invalid buyer order. No customer release is required in that case; the disposal request forecloses any later recording. The module follows the proved R7 deletion request with cleanup and TDD1. If R7 already accepted a disposal request, follow its frozen case. To dispose of a released daughter, prove the exact R7 request and reconcile the authenticated resources and outstanding console operations before sending TDD1. Confirmed retired undelivered cleanup credits the original ordering wallet under R3. Only after proof of the original downstream refusal, relay that exact certification, recording or disposal notification via the historical-answer V12 form in C10.2. Do not resubmit the original accepted Nitro answer, repeat W6/summary or relay an unknown outcome. D5 never changes miner D4 or writes W6 during deletion.
```

### C13.4 M

Old

```text
  time in milliseconds (W1). After a successful `recheck` (T §22) it sends the same way a success answer with
  `order = 0`, `attempt = 1` and `wallet` = the wallet of the order that delivered the machine; it sends it
  once, D3 does not resend it, and a restart drops it. A process restart
```

New

```text
  time in milliseconds (W1). After a successful `recheck` (T §22) it sends a success answer with `attempt = 1`
  and the original ordering wallet. For a miner use TDA1 and `order = 0`. For a daughter use TDA2 and the original
  nonzero order plus its original delivery digest. Send a recheck once; D3 does not resend it and a restart drops it.
  A process restart
```

### C14.1 M

Old

```text
| `tee.policy` | verifier contract | `scope`, `effective_at`, `critical` (K4, V10) |
```

New

```text
| `tee.policy` | verifier contract | `scope`, `effective_at`, `critical` (K4, V10) |
| `tee.verifier.clouds` | fixed SNP verifier contract | `release_id,csp_ids_sha256` (V2 admission or replacement) |
| `tee.verifier.clouds_retiring` | fixed SNP verifier contract | `release_id,retire_at` (V2 retirement) |
```

C14.2 and C14.3 are retired historical proposal numbers; no operating requirements remain under those numbers.

### C14.4 M

Old

```text
- **V2.** Lets only the contract with the deployer and miner code admit a release; the verifier contract applies it when `admit` arrives (scenario 4.1). `admit` (#2) only from the contract with the deployer and miner code, else
  `unauthorized`: store its measurements, `csp_ids` and `module: bool` in `admitted` (K3); a repeated `admit` of a release replaces them and keeps the release's `retire_at`, so it never undoes a retirement. `retire{release_id,
  retire_at}` (#40) only from the same contract, else `unauthorized`: store `retire_at` with the release in
  `admitted`, else `malformed`. From `block_time >= retire_at` on the release is not among the admitted releases of V5, so a
  `verify` of it, a renewal included, fails as for a release never admitted.
```

New

```text
- **V2.** Lets only the contract with the deployer and miner code admit a release; the verifier contract applies it when `admit` arrives (scenario 4.1). `admit` (#2) only from the contract with the deployer and miner code, else
  `unauthorized`: store its measurements, `csp_ids` and `module: bool` in `admitted` (K3); a repeated `admit` of a release replaces them and keeps the release's `retire_at`, so it never undoes a retirement. `retire{release_id,
  retire_at}` (#40) only from the same contract, else `unauthorized`: store `retire_at` with the release in
  `admitted`, else `malformed`. From `block_time >= retire_at` on the release is not among the admitted releases of V5, so a
  `verify` of it, a renewal included, fails as for a release never admitted.
  For each SNP miner V2 admission or replacement emit `tee.verifier.clouds{release_id,csp_ids_sha256}` from that fixed SNP verifier, hashing RFC 8785 JSON of the exact ordered `csp_ids` array. On retirement emit `tee.verifier.clouds_retiring{release_id,retire_at}` from the same verifier. Emit these events atomically with the corresponding V2 state change. Every field uses M §3.1, including a 32-byte hash and U64 retirement time. This commits the effective VLEK membership independently of the V4 policy hash, which excludes release entries. GOSH Sandbox checks its selected miner release and authorized policy against these exact effective records.
```

### C14.5 M

Old

```text
  that is at or before chain time, or 0 if there is none, counted as P17 counts `critical_at`; the same K4 upgrade
  reaches all three before `effective_at`, so they switch together, and `verified` (#7) carries it (W3).
```

New

```text
  that is at or before chain time, or 0 if there is none, counted as P17 counts `critical_at`; the same K4 upgrade
  reaches all three before `effective_at`, so they switch together, and `verified` (#7) carries it (W3).

  For GOSH Sandbox decisions prove the affected fixed verifier's actual selected code and its matching Code Library record at the decision checkpoint. The authorized verifier release must supply reproducible code and canonical V4 policy bytes and K4 transitions, including the previous policy during grace. Match the exact selected code hash and verify the bytes and transition schedule against the policy constants the code applies; use the applicable entry at that checkpoint's chain time. For an existing selection the network release must supply and authenticate the same baseline from the exact deployed artifact, or deploy an authorized compatible selection before serving Sandbox. A later `policy_announce` has no authority to select the Sandbox policy. Missing or unverifiable selection, schedule or policy prevents use.
```

### C15.1 M

Old

```text
- **What it is:** The contract of one module operator that takes orders for a machine with a miner.
```

New

```text
- **What it is:** The contract of one module operator that takes orders for a machine with a miner. See R7 for the separate daughter methods and state.
```

C15.2 is a retired historical proposal number; no operating requirement remains under that number.

### C15.3 M

Old

```text
- **What it stores:** `hosting` (R1), `orders` (u64, the last order number), `admitted` (the
  admitted miner release ids, each with its `retire_at` once retired) and `code_locked` (K4).
```

New

```text
- **What it stores:** `hosting` (R1), `orders` (u64, the last order number), `admitted` (the
  admitted miner release ids, each with its `retire_at` once retired) and `code_locked` (K4). Keep the K1 package vector from init for daughter checks. An existing account that discarded it may recover the original vector in an authorized K4 migration only if the supplied bytes reproduce both its own full K1 order address and its stored K1 code-contract address. Install no daughter admission or orders through migration. R7 stores each admitted daughter release's immutable ServiceBinding digest, the latest notified serving module pair and pending daughter entries.
```

### C15.4 M

Old

```text
- **Which events it emits:** `deploy.order`, `miner.order.hosting`, `tee.code.locked`.
```

New

```text
- **Which events it emits:** `deploy.order`, `miner.order.hosting`, `tee.code.locked`. See R7 for the separate daughter methods and state.
```

### C15.5 M

Old

```text
- **R1.** Keeps the hosting providers that can be ordered, with their prices, as the contract's data with a setter for
  its module operator, so they are tuned without a new contract (introduction); the order contract applies it at `init`
  and on `set_hosting` (scenario 4.10). `hosting` is a list of entries `{number, name, price}`: `number` a u16,
  unique in the list; `name` the provider id of a console plugin of the deployment module (T §22), ASCII of at most
  16 bytes; `price` a u128 in SHELL base units. The supported bound for the stored compact UTF-8 JSON array is
  410 bytes: the measured pinned runtime limit for `miner.order.hosting` is 500 aggregate payload bytes, of
  which the event name, address topic and field name consume 90 bytes. The module operator lists only plugins in its serving
  module's image that can deploy every miner release its contract admits (R6). `init` sets `hosting` empty, so every order is refused
  until `set_hosting`, and emits
  `miner.order.hosting`. `set_hosting{hosting}` (#31) only from the module operator, the deploy's `owner_id` (K1), else
  `unauthorized`; a value of the wrong form, else `malformed`. Effect: replace `hosting` and emit
  `miner.order.hosting` with the new list; it acts on the next `order`. The input encoding follows R5.
```

New

```text
- **R1.** Keeps the hosting providers that can be ordered, with their prices, as the contract's data with a setter for
  its module operator, so they are tuned without a new contract (introduction); the order contract applies it at `init`
  and on `set_hosting` (scenario 4.10). `hosting` is a list of entries `{number, name, price}`: `number` a u16,
  unique in the list; `name` the provider id of a console plugin of the deployment module (T §22), ASCII of at most
  16 bytes; `price` a u128 in SHELL base units. The supported bound for the stored compact UTF-8 JSON array is
  410 bytes: the measured pinned runtime limit for `miner.order.hosting` is 500 aggregate payload bytes, of
  which the event name, address topic and field name consume 90 bytes. The module operator lists only plugins in its serving
  module's image that can deploy every miner release its contract admits (R6). `init` sets `hosting` empty, so every order is refused
  until `set_hosting`, and emits
  `miner.order.hosting`. `set_hosting{hosting}` (#31) only from the module operator, the deploy's `owner_id` (K1), else
  `unauthorized`; a value of the wrong form, else `malformed`. Effect: replace `hosting` and emit
  `miner.order.hosting` with the new list; it acts on the next `order`. Retain the original daughter cleanup routes under D5.
  The input encoding follows R5. See R7 for the separate daughter methods and state.
```

### C15.6 M

Old

```text
- **R5.** Fixes the order contract's call and event encodings, so wallets and event readers agree on every byte
  (scenarios 4.1 and 4.10). Methods: `miner.order.order` (#30), `miner.order.set_hosting` (#31),
  `miner.order.transfer` (#34), `miner.order.admit` (#2), `miner.order.retire` (#40), `lock_code` (#41, K4) and `receive` (#19); their ids are those the AVM SDK
  builder derives from the names. Each input is one ABI `bytes` value holding one JSON object with exactly
  its rule's fields. `order`, `set_hosting`, `transfer`, `admit`, `retire` and `lock_code` accept ordinary internal messages
  only, never callbacks; a callback or an external caller is `unauthorized`, even if its address
  matches the authorized account. `lock_code` and `receive` have `{}`. A missing, duplicate or unknown field or wrong encoding is `malformed`.
  `provider` and hosting `number` are JSON integers in the u16 range; `name` is an ASCII JSON string of at
  most 16 bytes; `price` and `amount` are JSON integers in the u128 range; `release_id` is lowercase hex
  of 32 bytes; `retire_at` is a JSON integer in the u64 range, chain time in seconds. `hosting` is the JSON array of R1 entries. Event `deploy.order` fields: `order` u64,
  `wallet` 64 bytes (`dapp_id ‖ account_id`), `provider` u64 within the u16 range, `name` its ASCII bytes,
  `release_id` 32 bytes and `price` u128. Event `miner.order.hosting` has `hosting`, the UTF-8 bytes of the
  stored JSON array. Topics are the contract's address (§3.1). Calls return no data; an accepted `order`
  emits `deploy.order`, `set_hosting` emits `miner.order.hosting`, and `transfer` sends the money (R3).
  A failed call returns its R4 status without application effects, so the runtime's standard failure settlement
  returns the attached value without a second contract refund. Failure settlement, including receiver-fee
  shortfalls and callback requests, follows the pinned runtime's
  `message-semantics.md:156–185` (AVM source `specs/avm-vm/message-semantics.md` at revision a86afc46fa2f, lines 156-185).
  It is distinct from successful R2 change through `receive`. The SDK output envelope is pinned to
  [`198a7edb`](https://github.com/gosh-sh/avm-sdk/blob/198a7edb5323c9abbe7166c820c6741daae9ac8c/crates/avm-contract-sdk/src/output.rs).
```

New

```text
- **R5.** Fixes the order contract's call and event encodings, so wallets and event readers agree on every byte
  (scenarios 4.1 and 4.10). Methods: `miner.order.order` (#30), `miner.order.set_hosting` (#31),
  `miner.order.transfer` (#34), `miner.order.admit` (#2), `miner.order.retire` (#40), `lock_code` (#41, K4) and `receive` (#19); their ids are those the AVM SDK
  builder derives from the names. Each input is one ABI `bytes` value holding one JSON object with exactly
  its rule's fields. `order`, `set_hosting`, `transfer`, `admit`, `retire` and `lock_code` accept ordinary internal messages
  only, never callbacks; a callback or an external caller is `unauthorized`, even if its address
  matches the authorized account. `lock_code` and `receive` have `{}`. A missing, duplicate or unknown field or wrong encoding is `malformed`.
  `provider` and hosting `number` are JSON integers in the u16 range; `name` is an ASCII JSON string of at
  most 16 bytes; `price` and `amount` are JSON integers in the u128 range; `release_id` is lowercase hex
  of 32 bytes; `retire_at` is a JSON integer in the u64 range, chain time in seconds. `hosting` is the JSON array of R1 entries. Event `deploy.order` fields: `order` u64,
  `wallet` 64 bytes (`dapp_id ‖ account_id`), `provider` u64 within the u16 range, `name` its ASCII bytes,
  `release_id` 32 bytes and `price` u128. Event `miner.order.hosting` has `hosting`, the UTF-8 bytes of the
  stored JSON array. Topics are the contract's address (§3.1). Successful ordinary calls return no data except the
  R7 recording receipt under MessageIsolated, including a matching no-effect repeat. G11 handles that exact success body.
  An accepted `order` emits `deploy.order`, `set_hosting` emits `miner.order.hosting`, and ordinary `transfer`
  dispatches the R3 or R7 action. Flagged G11 callbacks use their designated handlers separately from ordinary calls.
  A failed call returns its R4 status without application effects, so the runtime's standard failure settlement
  returns the attached value without a second contract refund. Failure settlement, including receiver-fee
  shortfalls and callback requests, follows the pinned runtime's
  `message-semantics.md:156–185` (AVM source `specs/avm-vm/message-semantics.md` at revision 9771f1638e96, lines 156-185).
  It is distinct from successful R2 change through `receive`. The SDK output envelope is pinned to
  [`6adc85f1`](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/crates/avm-contract-sdk/src/output.rs). See R7 for the separate daughter methods and state.
```

### C15.7 M

Old

```text
  keeps them deployable by R1 and R6. An unservable paid order stays open until a module release can serve it (D4). `order{provider, release_id}` (#30) from any wallet: `provider` is the
  `number` of an entry of `hosting`, else `unknown_provider`; `release_id` is 32 bytes in `admitted`, else
  `not_admitted`; the attached value is at least that entry's `price`, else `underpaid`; a body of another form,
  else `malformed`. A refused order returns its R4 failure status and commits no state, event or outbound
  message; the runtime returns the attached value by the same failure settlement as every failed internal call
  (R5). The contract sends nothing on refusal. Effect of an accepted order: `orders += 1` and emit
  `deploy.order{order = orders, wallet = sender, provider, name, release_id, price}` with the entry's `name` and
  `price`. The contract keeps exactly that `price` and sends the change, the attached value minus `price`, back to
  the ordering wallet with `receive` (#19). This successful change message pays its own network fee from
  the change, and change that does not cover that fee is not sent. The
  caller always pays its own gas and FUEL reserve. The change's outgoing reserve must not be copied from
  the inbound reserve or chosen by the caller: only the outgoing payment's required fee may reduce change.
  A caller-chosen reserve cannot reduce the amount returned. The pinned runtime's cross-DApp delivery fee
  remains one SHELL; a local-free return pays none. This fixed fee is validated in the pinned runtime's
  `avm-config` (AVM source `node/libs/avm-config/src/lib.rs` at revision a86afc46fa2f, lines 321-324);
  a changed fee needs a compatible contract revision before use.
```

New

```text
  keeps them deployable by R1 and R6. An unservable paid order stays open until a module release can serve it (D4). `order{provider, release_id}` (#30) from any wallet: `provider` is the
  `number` of an entry of `hosting`, else `unknown_provider`; `release_id` is 32 bytes in `admitted` or the distinct active daughter set of R7, else
  `not_admitted`; the attached value is at least that entry's `price`, else `underpaid`; a body of another form,
  else `malformed`. A refused order returns its R4 failure status and commits no state, event or outbound
  message; the runtime returns the attached value by the same failure settlement as every failed internal call
  (R5). The contract sends nothing on refusal. Effect of an accepted order: `orders += 1` and emit
  `deploy.order{order = orders, wallet = sender, provider, name, release_id, price}` with the entry's `name` and
  `price`. The contract keeps exactly that `price` and sends the change, the attached value minus `price`, back to
  the ordering wallet with `receive` (#19). This successful change message pays its own network fee from
  the change, and change that does not cover that fee is not sent. The
  caller always pays its own gas and FUEL reserve. The change's outgoing reserve must not be copied from
  the inbound reserve or chosen by the caller: only the outgoing payment's required fee may reduce change.
  A caller-chosen reserve cannot reduce the amount returned. The pinned runtime's cross-DApp delivery fee
  remains one SHELL; a local-free return pays none. This fixed fee is validated in the pinned runtime's
  `avm-config` (AVM source `node/libs/avm-config/src/lib.rs` at revision 9771f1638e96, lines 321-324);
  a changed fee needs a compatible contract revision before use.
  For the R7 daughter class, the exact body is `order{provider,provider_name,hosting_profile_sha256,tenant_sha256,release_id,service,lease,lease_owner,lease_nonce,lease_init_hash,seller_pubkey,ordering_pubkey,module_release_id,module_generation,service_binding,authorization}`. Use the exact R1 ASCII encoding for `provider_name` and X3's 32-byte `hosting_profile_sha256`, frozen from the admitted R1 entry and the R5 u64 encoding for `module_generation`. Use R5 encodings: full service and lease addresses, each key, lease_owner, lease_nonce, lease_init_hash, module release id and tenant digest each 32 bytes, and the authorization 64 bytes, all lowercase hex without prefixes. The executing order account requires its authorized compatible initialization and the ServiceBinding digest installed for this daughter release by authenticated admission in R7, else `not_ready`. Require the supplied serving pair to equal the latest R7-admitted module pair, else `not_ready`. K3 may already have changed the serving pair before R7 sees the update. A purchase against the earlier local admission is subject to turnover settlement under R3/R7. The payer verifies compatible initialization and code selection history, installed binding and eligible serving module release before signing and paying. Preserve the miner encoding. R5/V10 native numbers and address fields keep their declared encodings; the nested service_binding is a canonical Sandbox-specific object under GOSH Sandbox Interfaces §§1–2.
  Check the opening `service_binding` of GOSH Sandbox §4 against that release's digest. Reconstruct ServiceInit using that opening, the executing order account's K1 GOSH DApp id and init package vector, and `seller_pubkey`. Derive the K1 seller wallet separately; derive the seller-owned external originator Service address from seller_pubkey and reconstructed ServiceInit exactly X2. Compare the full address, not a GOSH DApp child. Derive the dedicated K1 wallet from `ordering_pubkey` and require it to be the exact ordinary internal W1 sender and to differ from the seller wallet. Require the supplied service to match. Using the admitted ServiceBinding.order_package, lease_owner, empty ui_name, ASCII sandbox.order followed by lease_nonce[32], and lease_init_hash as the native BLAKE3 init-data hash, derive the K1 account id and require the supplied full lease address to equal the originator address (dapp_id=account_id). The admitted order package is the immutable no-owner package and fixed selection of GOSH Sandbox §§2–4. The measured parent verifies the actual committed funded pending order before authorizing R2; the contract does not read foreign state. Construct the exact typed canonical DaughterOrder of GOSH Sandbox §4 and Interfaces §§1–2 (convert native R5 numbers to checked decimal strings) with the actual destination, current hosting price and provider name, supplied tenant digest, full lease address, its owner/nonce/init hash and checked next R2 order number. Compare `provider_name` with the current entry for `provider` before taking any value as price. An otherwise valid encoding with a different name is `unauthorized`. Strictly verify the seller signature over its SHA-256. A malformed opening is `malformed`; a different commitment, wallet or other authorization mismatch is `unauthorized`. A refused order takes no principal. The order counter prevents replay. A proved refusal before any daughter order exists, including a changed receiver counter, permits fresh signed authorization using the current finalized counter and the same dedicated ordering wallet after verifying actual returned funds, nonce/balance and current buyer-order eligibility. Unknown outcome permits no repeated purchase. Freeze the order, original wallet, provider number and name, tenant digest, daughter release, service, derived full seller wallet, full independent lease address and binding digest, module release and generation, K1 operator as fixed proceeds recipient, and exact price and emit `deploy.daughter.ordered`. Historical readers obtain the tenant digest and full lease address from that event’s proved originating R2 input. Reserve the full daughter price until authenticated disposition under R7. No admin or package key can authorize a debit or substitute its recipient. Ordinary R3 withdrawal and operating charges cannot draw from held prices or cash reserved for refunds under R3. The module operator funds their attributable fees and storage separately. Apply R5 refusal when bounded state has no room.
```

### C15.8 M

Old

```text
  release is admitted as before, and from `block_time >= retire_at` on it is not in `admitted`: an `order` of it
  is `not_admitted`.
```

New

```text
  release is admitted as before, and from `block_time >= retire_at` on it is not in `admitted`: an `order` of it
  is `not_admitted`.

- **R7.** Require compatible authorized selection and initialization for daughter admission and transitions, else `not_ready`. Accept `miner.order.admit_daughter{release_id,hosting_profile_sha256,provider_name,service_binding_sha256,module_release_id,module_generation}` only from the fixed K1 code contract under X3. Install immutable exact profile association tuples under X3 for each release/profile and serving generation. Require identical binding and provider identity on repeat for that exact release/profile/serving generation and refuse conflict as `malformed`; different separately admitted profile rows do not conflict. Keep the newest notified module generation and its release for future orders. An older notice cannot roll that pair back. An equal generation must name the same module release. An identical repeat has no effect. A new release association can admit replacement Sandbox packages. Accepted orders retain their original terms. Only the fixed K1 code contract may send `miner.order.retire_daughter{release_id,retire_at}`. Commit distinct daughter admission and retirement with their §3.1 events. Freeze the kind at R2. Miner orders cannot enter these transitions. Retirement applies to new daughter orders from the recorded `retire_at` and preserves existing disposal.
  `miner.order.daughter_delivered` accepts only the fixed K1 contract with the deployer and miner code and matching paid daughter order, provider, daughter release and original wallet. Before crediting proceeds, require the original module release and generation frozen at R2. Trust only the exact original K3 certification. A relay can have a different submitting release. Credit the frozen K1 operator. For a certification under K3 and before an accepted disposal request, record the original delivery, machine and image hashes, release that held price to R3 operator proceeds and emit `deploy.daughter.recorded`. Identical recorded delivery has no business effect. Refuse conflicts. The K3 certification is authoritative for the delivery cutoff irrespective of the local retirement notification. No delivery can be recorded after an accepted disposal request or rollover refund. On a matching notice, return the G11 success body with exact R5 JSON bytes `{order,module_generation,delivery_answer_sha256}` after recording or when its matching recording is already committed or permanently foreclosed by the frozen R7 case. The receipt has no price or authority effect.
  `miner.order.release_daughter{order}` accepts only an ordinary internal message from the exact full independent buyer order address frozen at R2 and derived from the admitted fixed package (G9, GOSH Sandbox §§2–5). That fixed code emits only while CLOSED. Derive the exact module Placement digest from the stored order, K1 operator, original wallet and provider; store release and emit `deploy.daughter.released` on first acceptance. The caller supplies no allocation or foreign state claim. Identical valid repeat has no effect; reject a different sender. This zero-principal notice needs no seller service relay.
  `miner.order.delete_machine{order}` requires the original ordering wallet. If R7 has recorded module delivery, require the committed exact-lease release as before. If no delivery is recorded, accept the original wallet's undelivered disposal without that release; the same local transaction freezes the zero-delivery case and forecloses later recording. A delivery certified by K3 but not yet recorded at R7 cannot authorize a rental delivery; a subsequent matching recording receives the existing permanently-foreclosed receipt without proceeds. If recording commits first, ordinary release is required. Freeze the recorded delivery hash or zero and emit `deploy.delete.order`. Prevent any later delivery from changing that case. `miner.order.confirm_daughter_deletion` accepts only fixed Nitro and the exact request, original order/wallet/provider/release and frozen hashes. Require the authenticated original R7 disposition on replay. A currently serving successor of the same operator may prove absence for the exact frozen request under T §22.6 against the frozen R2 tenant, using its own cleanup signature. This authorizes only cleanup, never delivery; a different original module release cannot claim operator proceeds on an undelivered order. If turnover has already disposed of the held price under R3, any later cleanup completes only disposal. An identical recorded completion is a no-op. Emit `deploy.delete.completed` on the first accepted outcome 0 or 2. For an order frozen as undelivered, outcome 2 makes the full held price refundable only to the original ordering wallet under R3. Outcome 0 releases an elective undelivered disposal's held price to ordinary R3 proceeds only on authenticated cleanup by the original purchase module release and generation before effective retirement under K3. Use the authenticated original disposition if its acknowledgement arrives later and principal is still held. A successor outcome 0 completes cleanup but leaves any held price for the K3 turnover decision. A recorded delivery was already settled and has no second price disposition. Once a deletion is requested, reordering, duplicate results or late certification cannot create a second disposition.
  Accept a turnover authorization only by ordinary `miner.order.transfer{order,module_generation}` from fixed K3, after matching the generation to the live order. If the price is still held and no delivery or financial disposition has committed, send the full price to the fixed ordering wallet as the R3 refund in the same transaction and emit `deploy.daughter.refund_sent`. Apply the R3 funding rules before sending. A duplicate notice or a late terminal message can add no second price disposition. Preserve the original R7 release, request and cleanup checks independent of refund.
  Remove the daughter record after confirmed cleanup and settlement of its held price, including an authenticated success of any required refund. Before lookup require an ordinary internal message and check its format and any fixed K3 or Nitro source. Enforce the exact lease or wallet check when the entry exists. For a well-formed order-addressed R7 message with `0 < order <= orders` and no pending daughter entry, return success without business effect, event or outbound intent. Return the exact G11 recording receipt if that message is a certification notice from fixed K3. A miner order number and a settled daughter order number give the same result. The existing high-water mark and lookup suffice. No call for a missing entry starts or recreates a daughter order; a future or zero order is `malformed`. Historical readers use the original finalized events.
  Apply R5 exact-key JSON ABI, with u64 order/time, u16 provider, lowercase hex digests and full addresses. A wrong caller is `unauthorized`, bad encoding or a conflicting binding is `malformed`, missing admission is `not_admitted`, a needed delivery, release or terminal outcome is `not_ready` and a consumed request is `closed`. Notify successes as in §3.1 and refused sends under G11.
```

### C15.9 M

Old

```text
  Codes (§3.2): `unauthorized`, `malformed`, `underpaid`, `not_admitted`, `unknown_provider`, `full`.
```

New

```text
  Codes (§3.2): `unauthorized`, `malformed`, `underpaid`, `not_admitted`, `unknown_provider`, `full`. Daughter R2, R3 and R7 also use `not_ready` for missing prerequisites including a stale serving admission or a pending turnover decision, R3 uses `not_covered` for inadequate refund reserves, and R3 and R7 use `closed` for consumed operations where specified.
```

### C15.10 M

Old

```text
- **R3.** Gives the money of the orders to the module operator, which alone decides where it goes next; the order contract applies
  it when `transfer` arrives. `transfer{amount}` (#34) only from the module operator, the deploy's `owner_id` (K1), else
  `unauthorized`; `amount` is a u128 in SHELL base units not above the contract's balance, else `malformed`. Effect:
  send `amount` to the module operator with `receive` (#19). The order contract pays its own execution and
  storage costs from order money, so its operation does not rely on B10's shared-contract top-ups.
```

New

```text
- **R3.** Gives the money of the orders to the module operator, which alone decides where it goes next; the order contract applies
  it when `transfer` arrives. `transfer{amount}` (#34) only from the module operator, the deploy's `owner_id` (K1), else
  `unauthorized`; `amount` is a u128 in SHELL base units not above the contract's balance, else `malformed`. Effect:
  send `amount` to the module operator with `receive` (#19). The order contract pays its own execution and
  storage costs from order money, so its operation does not rely on B10's shared-contract top-ups.
  For an order account that supports R7, compute the operator's transferable SHELL as the current SHELL balance less held daughter prices, outstanding refund liabilities not already debited in flight and the actual native fee debit of that withdrawal, with a floor of zero and no arbitrary future-operation/storage minimum (X2). Reserve each price once and check the balance after allowing for the costs of the withdrawal. For R7 refunds reuse `transfer{order}` with the R5 u64 order, only from the original ordering wallet. If the price is still held for a turnover decision, send the operator-funded zero-principal K3 request under R7, under X13.1 and emit `deploy.daughter.refund_requested`. Fund the request and reply under G6. The authenticated reply starts the first W2 refund under R7. The wallet may repeat the turnover request after a proved refusal. Pay available refund principal only to the same wallet by W2, emit `deploy.daughter.refund_sent` and request a G11 callback linked to the exact original order under G11. On send, debit the refund principal from the cash reserved for that order. Authenticate the callback against the refund of the matching order and its original wallet. On success mark the refund paid and remove the R7 record if disposal is complete. On proved refusal reopen the original principal obligation and count only actual callback SHELL as recovered cash; owner funds shortfall before exact retry through `transfer{order}` (X13.1). Never equate logical due with returned cash. Emit `deploy.daughter.refund_outcome` for the committed callback. Only available refund principal may be sent. After sending, a further collection before the callback returns `not_ready`. A refund already paid, or an assigned order with no daughter record, returns `closed`. The operator funds its order contract under G6/G11; insufficiency retains actual outstanding obligations and refuses unaffordable effects under X2. Native return remains in the original sending account under G6/G11 and its original business obligations.
```

### C16.1 M

Old

```text
- **G11.** Lets a caller read why a contract refused a call from the AVM status alone; every contract of this
  section applies it to every refused call. A refusal returns the AVM failure status that §3.2 gives its code.
  A contract learns of the refusal of its own message from the AVM callback it asks for on that message and
  emits a failure event with the status; a callback with status 0 emits nothing. A failure callback has an
  empty body and names the refused message by its hash (AVM `message-semantics.md`), which the program that
  signed the call does not know before the wallet executes it; so the event names its source, the contract
  that refused, and the handler that the sender named, and `tee.wallet.sent` (W1) names the call by its nonce. The wallet asks for it on each message it sends (#44), naming the method of
  that message as the handler, and emits `tee.call.failed{to, method, status}`: `to` the callback's
  source, `method` that method's id and `status` the status (`to` 64 bytes, `dapp_id ‖ account_id`,
  `method` and `status` u64; 173 bytes: 64 topic, 15 name, 14 field names and 80 values). A handler
  changes no state and does not decode it, so it runs within the fixed callback budget of 1 SHELL at any
  state size (AVM SDK `fuel-and-fees.md`). The sender pays the fixed `CALLBACK_FUEL_FEE` of 1 SHELL for
  each message that asks for a callback, from its own balance (G6).
```

New

```text
- **G11.** Lets a caller read why a contract refused a call from the AVM status alone; every contract of this
  section applies it to every refused call. A refusal returns the AVM failure status that §3.2 gives its code.
  A contract learns of the refusal of its own message from the AVM callback it asks for on that message and
  emits a failure event with the status; a callback with status 0 emits nothing. A failure callback has an
  empty body and names the refused message by its hash (AVM `message-semantics.md`), which the program that
  signed the call does not know before the wallet executes it; so the event names its source, the contract
  that refused, and the handler that the sender named, and `tee.wallet.sent` (W1) names the call by its nonce. The wallet asks for it on each message it sends (#44), naming the method of
  that message as the handler, and emits `tee.call.failed{to, method, status}`: `to` the callback's
  source, `method` that method's id and `status` the status (`to` 64 bytes, `dapp_id ‖ account_id`,
  `method` and `status` u64; 173 bytes: 64 topic, 15 name, 14 field names and 80 values). A handler
  changes no state and does not decode it, so it runs within the fixed callback budget of 1 SHELL at any
  state size (AVM SDK `fuel-and-fees.md`). The sender pays the fixed `CALLBACK_FUEL_FEE` of 1 SHELL for
  each message that asks for a callback, from its own balance (G6).
  The sandbox configuration and independent orders and the module order contract use ordinary G11 refusal reporting. Daughter refunds under R3 update the corresponding business state; independent Sandbox orders use native external deploy over the committed fixed code. Check the AVM callback flag, designated handler and expected source. Where a callback changes business state, apply it to the matching deploy or order once. A callback sends no payment.
  For the zero-principal daughter admission, certification, disposal and K3 governance and turnover notices, the fixed sending accounts use stateless G11 handlers. Use MessageIsolated execution for K3 and R7 on the recording and callback leg. K3 also uses G11 for R7 recording, retaining only the pending certification commitment; this existing bounded commitment lookup is measured under the actual native callback limit. On receipt of a flagged status-zero callback under the recording handler from the exact fixed K1 order account, decode the R7 success body, match the order, generation and original answer digest to the pending record, and discard it. Store the original answer digest with that commitment for this check. On refusal retain the commitment and emit the G11 failure event. A refused R7 recording can use the exact V12 record relay. The K3 recording callback changes only the certification commitment. Each asks for the callback on its own outbound message, with the outbound selector as handler. For a refused callback, authenticate the AVM callback flag and handler and emit `tee.call.failed{to,method,status,cause_msg_hash}` on refusal. Use the same `to`, `method` and `status` types and include the 32-byte VM-provided `CallbackHeader.cause_msg_hash`. The emitter is the original sender. A stateless success stores no state and emits no callback event. The independent Sandbox Order uses existing G11 callback linkage to the exact original business effect where its outcome changes an obligation; no per-payer ledger or mandated physical state layout. Only its funded operational init emits the actionable created event; no factory, slot-release or admission exchange is needed. The independent Sandbox order's refused outbound messages use existing G11 and the same `tee.call.failed{to,method,status,cause_msg_hash}` under G11; no separate Sandbox alias.
```

### C16.2 M

Old

```text
| `tee.call.failed` | wallet | `to`, `method`, `status` (a message the wallet sent that the contract `to` refused: its method id and the AVM status, G11) |
```

New

```text
| `tee.call.failed` | wallet | `to`, `nonce`, `status` in the current compatible G11 wallet; historical method-only events remain readable only for their original release. |
| `tee.call.failed` | Nitro verifier contract | `to`, `method`, `status`, `cause_msg_hash` (its refused daughter admission, certification, recording or disposal notification, G11) |
| `tee.call.failed` | contract with the deployer and miner code | `to`, `method`, `status`, `cause_msg_hash` (its refused daughter recording, governance or turnover notification, G11) |
| `tee.call.failed` | order contract | `to`, `method`, `status`, `cause_msg_hash` (its refused K3 turnover request, G11) |
```

### C17.1 M

Old

```text
  addresses, and every client switches to them.
```

New

```text
  addresses, and every client switches to them.
- Sandbox services, the deployment module when serving daughter orders and the customer and embedded buyer clients read the block manager's GraphQL `blockchain { avm_events }` through the AVM SDK. Page and resume after the last processed row. For critical money and authority decisions verify finalized proofs with expected emitter, action, scope and chain order/time under GOSH Sandbox §§2,5. Miners discover tee.sandbox.order_created across DApps by the existing event class/name and topics; covered and ordinary rentals use the same event and current-order predicate under X7. Before allocating resources or spending, verify the VM-owned source and transaction, actual immutable admitted package and selected code, successful funded operational init, canonical order identity and current PENDING state/balance under §2. Matching topics alone carry no authority. A verified event may be accompanied by the originating transaction and argument bytes needed to interpret its commitments.
```

### C17.2 M

Old

```text
  buyer's machine.
```

New

```text
  buyer's machine.

  When inference is ordered the delivered GOSH Sandbox daughter enforces the customer's committed InferencePolicy under §5 and uses the per-offer market: only the order naming both seller wallet and provider id may be used. The daughter prepares its qualified funded deals and handovers in the background and uses only prepared candidates on the request or switch path. Its ordinary deal keys remain under C9. The customer receives the dedicated wallet key for C6 close, reclaim and sweep under GOSH Sandbox §5. No new authority to submit inference as the customer is created by the recovery interface. For GOSH Sandbox the measured daughter buyer keeps C9 deal keys and signs the covered order authorization under GOSH Sandbox §6. The customer funds the verified initialized dedicated buyer wallet directly by W2 after delivery and uses the exported seed for native wallet recovery; the original customer wallet is never imported.
```

### C18.1 O

Old

```text
- **Seller choice.** By default the buyer client draws a price with weight 1/price² and takes the seller with the highest rank at that price; the rank is the seller's uptime over the last 30 minutes (`RANK_WINDOW` in the parameters contract), from the results the book publishes. A seller whose failures are far worse than the others' gets no new sessions until it recovers, except a small share (C1).
- **Move.** Before the first token, on `429` or a failure (a 5xx error, a setup error, no connection or a silent seller, no first token within T of the connection or, on a kept connection, of the request), the buyer client at once orders a deal at another seller, sends the same request there and closes the old deal in the background. A move counts as a buyer disconnection (item 5 above): an attempt with a certified result is paid; a refusal, a silent seller or a certificate after the closing time is not. After the first token there is never a move (G7, C4).
```

New

```text
- **Offer choice.** By default the buyer client draws a price with weight 1/price² and takes the highest-ranked offer at that price. The rank is the uptime of that (seller wallet, provider id) over `RANK_WINDOW`, from the results the book publishes. C1 pauses a failing offer individually and applies its recovery share.
- **Move.** Before the first token, on `429` or a failure (a 5xx error, a setup error, no connection or a silent seller, no first token within T of the connection or, on a kept connection, of the request), the buyer client at once orders a deal from another eligible offer, excluding only the failed (seller wallet, provider id), sends the same request there and closes the old deal in the background. A move counts as a buyer disconnection (item 5 above): an attempt with a certified result is paid; a refusal, a silent seller or a certificate after the closing time is not. After the first token there is never a move (G7, C4).
```

### C18.2 M

Old

```text
- **P11.** Passes the admitted request to the miner unchanged; the seller program applies it after P10 passes (scenarios 4.4 and 4.8). Call `POST /v1/infer` (T §10.6) with the profile whose provider id the deal's terms name (S1), the canonical `model`, `stream` as the request body sets it (always `true` from the buyer client, C0) and `context` (G1, for this stream and `n`); forward the bytes unchanged; keep the receipt in memory with the certificate it sends for the request (P12) until its stream records that certificate or ends (P3).
```

New

```text
- **P11.** Passes the admitted request to the miner unchanged; the seller program applies it after P10 passes (scenarios 4.4 and 4.8). Call `POST /v1/infer` (T §10.6) with the profile whose provider id the deal's terms name (S1), the canonical `model`, `stream` as the request body sets it (always `true` from the buyer client, C0) and `context` (G1, for this stream and `n`); forward the bytes unchanged; keep the receipt in memory with the certificate it sends for the request (P12) until its stream records that certificate or ends (P3). For GOSH Sandbox Secure Inference, provide the approved binding during background stream qualification and enforce its live seller and upstream channels before prompt disclosure under the behavioral rules of GOSH Sandbox §5. Where the selected deal offers original receipts, serve the exact signed bytes while held under P11 through the authenticated TLS endpoint to the authenticated C2 deal key. Both interfaces are first-release requirements for TEE-flagged offers under X6.
```

### C19.1 B

Old

```text
- **Boosts.** On each accepted execution, update the open hour's accumulator and the source position. When closing an hour, save the hourly bucket, the total for the last 24 hours, and the status of that hour's snapshot: `price defined` when Q > 0, `no price` when Q = 0. Until input completeness is confirmed, the calculation waits for data. Every 5 minutes, record the user's credited seconds by event timestamps and include the closed window in the UTC daily total once (section 4). Process one payout at the end of the day.
```

New

```text
- **Boosts.** On each accepted execution, update the open hour's accumulator and the source position. When closing an hour, save the hourly bucket, the total for the last 24 hours, and the status of that hour's snapshot: `price defined` when Q > 0, `no price` when Q = 0. Until input completeness is confirmed, the calculation waits for data. Every 5 minutes, record the user's credited seconds by event timestamps and include the closed window in the UTC daily total once (section 4). Process one payout at the end of the day.
  For Sandbox referrals use the same book's native Boosts snapshot and the commission-receiving book's B9 surplus after B10 under X7. No sponsor, separate publisher or independent off-chain approval. Preserve actual paid work and referral payout as distinct effects.
```

### C20.1 M

Old

```text
  that reserve the message is delivered; the AVM burns what it does not use. A message that a key holder signs, sent
```

New

```text
  that reserve the message is delivered under the pinned AVM fee rules. Without a requested callback the unused
  paid-route FUEL reserve is burned; an automatic refund returns only the applicable transferred value. With a
  requested callback, success returns only refundable unused FUEL in SHELL; on an eligible failure it is merged
  with returned transferred SHELL after the receiver-fee shortfall, subject to the runtime's admission and frozen
  account rules. A local-free route commits zero reserve. The original sender pays the separate fixed callback fee.
  Actual native return stays with the original sending account, subject to its existing business obligations and original recipient rules. No separate fee-credit ledger. A message that a key holder signs, sent
```

### C17.3 M

Old

```text
Every event carries the
contract's address in its envelope and as its one topic.
```

New

```text
Every event carries the
contract's address in its envelope and as its one topic. The sole Sandbox discovery exception is `tee.sandbox.order_created`, which has exactly the full order address and the pinned order package id as its two topics (GOSH Sandbox §2). The event class is u64le(BLAKE3(ASCII exact event name)[0..8]), as S7 specifies. All other event classes follow their actual emitter conventions. Those topics are discovery hints, not authority; native limits remain unchanged.
```

## C21 — consolidated full-release canon amendments

The joined TEE_Market.md, TEE_Miner_Technical_Specification.md, TEE_Miner_Specification.md and TEE_Boosts_NACKL.md define the revised base operating rules. Use current GOSH_Sandbox.md, Interfaces, Security Protocol and X1–X14 for the Sandbox additions. Earlier Old/New pairs are retained as historical review context, not a second runtime requirement, except the New texts named at the top of this document; where their source or proposed New text predates the joined base or these current X/I/S rules, it is superseded. Apply the Sandbox additions to the revised base directly, including T §10.6 busy receipt and §10.7 durable receipt rules from #147. Preserve unaffected behavior.

- M K1/K2 and Service/Order/R2: #32 eleven-ID vector including mamaboard_catalog, ordinary external seller Service and current native publication dependencies (X2/X11, I §3). No new address scheme or implicit migration. Seller-owned dedicated native ordering wallets use existing custody (S8.2); no root registration, extra tool identity, shared IPC or time synchronization protocol.
- M G6/G8/G11/B14/R7 and T fee paths: existing SDK actual network charges and native sender/refund semantics, X2/X13/S8.4. No independent fee-credit ledger or fee collection methods, no fixed contractual fee reserve. The narrowly scoped seller-funded native storage attachment in S8.4 is a configurable native funding parameter and is not a fee deposit. R3/R7 daughter refund principal stays fixed; the operator covers actual committed native route, reserve and callback cost/shortfall from its own funds under G6/G11. Any older hard-coded route debit in implementation is to be corrected, not copied into the canon. Preserve fixed original principal obligations and actual native outcomes. State encoding is the actual approved implementation, not a new generic storage protocol; exact public wire, Init, signature and event encodings remain X11/I.
- M B9/B10/Boosts and W1/B4/B5/S1/S3/S4/S5/B6: X7 measured authorization while ACTIVE, compact authenticated Purchase commitment installed in the exact Book, no second confirmation, G3 due derived from B6, actual full positive W2 outcome only when needed, actual Book commission and native settlement after close. Ordinary benchmark includes positive capped sent payments in consistent units; referrals require confirmed full positive receipt. Final accepted count retained; no redundant negative notices. M C1 common-context comparison and zero-price precedence under X9 is a buyer-side rule exercised by the test buyer and by the measured Sandbox buyer when it makes automatic choices, not a mandate for a standalone production buyer application.
- M G10/B1/P8/C1/C2/C3 and T §§4/9–12: owner-granted actual canonical HTTPS endpoint, permissionless model Book, exact v3 signed URL, compact derived digest references, no provider/pair/Book listing or N2 revisions. X6 protected flag only with independently verified live evidence from the measured release/profile; no Tee-Admission or duplicate registry, no extra signed outcome. Native P11/P12 independent of missing protected receipt. K2 Book pins the immutable Order package.
- K3/V2/R1/R2 and T §22: X3/X14 direct K3→R7 qualified association, separate Nitro evidence/certification, fresh signed answer carried once, current effective K4 selection and authenticated opening under X12, raw V5 collateral or optional V4 cache. Existing Hosting/ConsolePlugin and provider-independent actual operation reconciliation. All admitted providers, existing native layer hashes and P13 authoritative.
- T measured signer and guest access: S4/S5/S8, I §4 and X12 ordinary bounded HTTPS, original evidence and safe pending W4 replacement, actual live TLS/attestation, key erasure and native rekey. Omit unused daughter encryption key and reuse exact retained live opening. Carry exact native receipt envelope once (X6). E2B and third-party modules confined; independent BYOP customer credentials/HTTPS through existing attested envs/file path and measured public egress, no market wallet/order or external proxy.  X5/X8 existing command/file/output and customer-side S3, no third-party proof verification. No sponsor, independent blockchain proof or clock, compute-only release stage, or public commercial HTTP control plane.

Current joined M/T/B rules supersede historical provider-profile pinning, G10 offer/renewal capacity and membership wire, callback/receipt and fee summaries in these historical Old/New pairs. X6 uses current G10 v3 exact endpoint/capacity fields and existing owner grants/K3/K4, with independent actual upstream attestation; retire historical provider/pair listing, membership notices, N2 revisions and profile_state/Admission inputs. Historical signed objects keep exact original bytes. Current M G11/W6/R2 and T §6.2/10.13 fix ordinary callback/order lineage and self-appraisal. Current T §15 defines exact selected-code opening retrieval. B5/S5 sends returned buyer-funded deployment reserve only to original Stream. X7 uses the 384-byte context hash, compact authorization and original callback handler identity; X3 uses direct K3→R7. The actual K4 opening is M's selected executable tee.policy.v1 static-data record (no custom section); actual code-bearing native bytes or approved public release/build artifact before binding, with optional post-binding seller/policy resend only. Existing Boosts rent prepayment stays per owner decision; no managed provider/GUI/SHELL funding service. These are operating-specification changes only. Independent review of the simplified exact source and actual provider/ABI/SDK qualification remains required; no Lean, TLA+, runtime or tests changed.

## C22 — owner-approved daughter and storage clarification (2026-12-20)

Apply G §3/§5 and its daughter-authority clarification, S8.2/S8.4 and Providers §VPSBG. Daughter authority is finalized Nitro mode-0 TDA2 deploy.result joined to original paid R2/K3/R7, then exact strictly later mode-1 deploy.daughter.rechecked under current Nitro policy; ordinary TDA1/R2 callback/W6 is unchanged. The NoCloud v2 seed is discovery plus console observation, never authority. The seller-funded native storage amount is a configurable funding parameter, not a rent price, new reserve ledger or retention at Close. All earlier production custody and disposal guards remain.
