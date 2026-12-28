# TEE market

Status: proposed whole-system operating revision; replaces revision 18 on acceptance.
Every contract is an AVM Rust contract, built and tested with the current AVM SDK release.

This document says who does what in the market: how a release is admitted, how a miner registers,
how a buyer's inference request goes to a seller, is answered and is paid. It owns the `TeeRegistration v1`
format. The miner itself is specified in the technical specification (T); O is the overview.

How the parts talk:

- Contracts send each other messages. Delivery is guaranteed, so no contract waits, retries or
  times out. The only replies are the AVM's reports: on a deploy (the deploy callback) and on a
  message whose refusal its sender reports (its callback, G11).
- A contract can read another contract's internal events (B13); its state is private. A seller's registration
  lives in its own wallet, which adds it to every offer and invoice it sends. A deployment module's wallet
  adds its registration to every deployment answer (W3, W4).
- The seller program, the buyer client and the deployment module send their messages through a network node that
  the AVM SDK selects; they and the seller's client read the contracts' events (3.1) from a Block Manager of the
  network over TLS, through its `blockchain { avm_events }` (AVM `event-log.md`, Block Manager AVM Event Index). They
  trust the AVM SDK and the checks that the SDK itself makes, and check nothing of the chain on their own: they take
  the Block Manager's rows as the chain's events, and an event missing from its rows is a defect of that Block
  Manager. The seller program and the deployment module read only the Block Manager that their measured
  release names by its HTTPS origin, and check its certificate against the release's trust roots, so neither the
  host nor the parent relay can put another one in its place; the buyer client and the seller's client read the one
  their user sets.
- No inference request waits for a message to the chain or for its processing. Each deal holds money ahead of its requests, the seller program admits each request from its own state,
  and the seller program and the buyer client follow the chain's events in the background (G8, P10, C8 to C11).
  The only chain reads on a request path are the seller program's reads of a deal it does not know yet (P10).
  When something goes wrong, the buyer client moves the session to another offer at once (C4).
- Each program follows the events it needs from the Block Manager (3.1), which delivers nothing unasked: it starts
  a read of its events once per block production time of the network, `time_to_produce_block_millis` of the
  network's global configuration (Acki Nacki `SPEC.md`), and at once after a read that took longer; a failed read is
  repeated as its program's rule states (5.8, D1). No request waits for it.
- Everything the seller program and the miner send that carries responsibility is signed in the TEE, so a
  contract or a buyer never has to trust the seller for it; only telemetry is exempt. The certificate of each
  request (G4), the attestation report and the owner binding (V5, W3) and each offer (G10) carry the miner's or the
  hardware's signature. A seller wallet message alone proves nothing, because the seller also holds the wallet key:
  a contract accepts a seller's statement only with its TEE signature, and the messages without one carry no
  responsibility (§3, signing column). The measured miner signs the actual verified inference endpoint, model Book and
  offered terms. TLS identifies the endpoint; no proof of provider-independent computation, actual upstream spend or truthful model weights follows.
- The numeric market economics and buyer tuning live in one parameters contract that only the GOSH multisig changes (5.10).
  Endpoints, model discovery and seller prices/selection are local authenticated configuration and measured facts, not Parameters data.
  The seller and buyer read authenticated numeric publications and the actual Book offers/events; they do not depend on a provider or membership registry.

- A value that a contract applies is that contract's data, not its code, so it can be tuned without a new contract:
  a method accepted only from the GOSH multisig changes it, and each change emits an event with the new values (§6).
  A verifier contract keeps its values itself (V11). A book gets its market values as in B13, and each stream
  contract keeps the terms of its deal (S1).
- The wallet upgrades under its own owner key; Boosts upgrades only by its own canonical wallet; Books upgrade on the latest GOSH multisig-approved Book code event. Each preserves its address and original business obligations (K2/K4, W1, B13, N4). Stream remains immutable; the separate historical minter artifact is not a current deployment requirement; Parameters has no new upgrade authority. The three verifier contracts, the contract with the deployer and miner code, the order contracts and the mining root contract retain the existing K4 governance. Only the GOSH multisig writes into the contract with the deployer and miner code. Package-version publication alone changes no deployed account.

**Protocol boundary.** Contracts accept native SHELL and the specified signatures/credentials. Users independently obtain and manage their own keys and balances at their chosen inference providers. The market does not create/fund provider accounts or keys, offer managed mining, acquire SHELL, mandate a GUI/CLI, subscriptions, fiat payments, product accounts or automatic top-ups. Any external client can implement its own UX over the same market APIs; funding origin is outside protocol. Ordinary hosting orders remain paid R2; product rental billing/renewal and subscriptions are external, not new market contracts.

## 1. Roles

- **GOSH multisig.** GOSH's multi-signature account. It deploys the shared contracts once, adds
  every new release to the contract with the deployer and miner code, sets the values of the parameters
  contract, sets the values the contracts apply (§6), and moves the K4 contracts to new versions of their code until it
  locks their code (K4).
- **Contract with the deployer and miner code.** The list of admitted releases of the deployment
  module and the miner, with their measurements. When a release is added, it tells the verifier
  contracts which measurements they may accept.
- **Parameters contract.** One for the network; holds buyer tuning, native market economics and the approved Book code selection under N2/N4. The GOSH multisig changes these values and each change emits the existing event. No provider, pair or model-book whitelist.


- **Verifier contract (SNP / TDX / Nitro).** It checks a miner's TEE attestation report; one per
  platform; only registration and renewal pass through it, deals never do.
- **Spot order book.** One per (model, flags). Each seller wallet can publish one offer per provider id in it. Buyers order a deal from one offer
  and top up the deal's money through the book.
- **Stream contract.** One per session of a buyer with one seller and one provider (a deal). It holds the buyer's money ahead
  of the session's requests, pays the seller's invoice of each request and returns the rest to the buyer when
  it closes.
- **Order contract (`miner.order`).** One per module operator. It takes a seller's order for a machine with its
  miner, against a price in SHELL that its module operator sets, and publishes the order for that operator's
  deployment module.
- **Boosts and mining root.** One Boosts per trading wallet, with independent Mamaboard and locked NACKL; the natively designated mining root mints and distributes paid-work rewards under TEE_Boosts_NACKL.md. No old PopitGame merge or user-level registry.
- **Wallet.** One standard owner-controlled wallet contract; its address follows
  from its fixed package identity and the public key, so anyone who knows the public key can compute it. Buyers and sellers send
  all their calls through their wallets, and all money goes to wallets. A seller's wallet also holds
  its miner's registration and sends offers and invoices only while that registration is valid.
- **Seller program (runs in the miner's TEE).** It registers the miner in the seller wallet,
  publishes offers, accepts buyers' requests, passes them to the miner and sends the invoice or the
  refusal for each deal.
- **Buyer client.** It gives the buyer's application the standard OpenAI Chat Completions API, so
  the application calls it as it would call any inference API. It orders a deal from the chosen offer when a session
  starts or moves, and keeps each deal's one-time keys on disk. It sends every inference request to the deal's seller at once and returns the answer to
  the application, and it tops up each deal's money in the background.

## 2. Terms

| Term | Meaning |
|---|---|
| GOSH | The company that builds the releases and controls the GOSH multisig. |
| TEE | A machine whose memory its host cannot read and which can prove what code it runs: AMD SEV-SNP, Intel TDX or AWS Nitro. |
| miner | The program in the seller's TEE that calls the provider and signs a certificate for each inference request (T). |
| provider | The inference service that the miner calls with the seller's credentials. |
| seller | The person who runs a miner and holds the seller wallet key. |
| seller's client | The owner's program outside the machine. It reads the `deploy.success` event of the owner's order and passes the address to the seller's `config`, and obtains original collateral, passes raw or optional cached input under V5/P2 (P2). |
| module operator | The owner of a deployment module: the account that the module's owner binding names as `owner_contract` (T §9.2), whose `dapp_id` equals its `account_id` (W3), as that of a standard wallet or of the GOSH multisig does. It has its own order contract (K1) and its own accounts at the hosting providers, sets its prices and gets the money of its orders (5.11). |
| deployment module | GOSH's program in an AWS Nitro enclave, run by a module operator. It follows the orders of its module operator's order contract on chain, orders a machine from a hosting provider, signs a `DeployCert` for it or a failure answer, and sends the answer to the Nitro verifier contract through its own wallet (4.10, 5.12, T §22). |
| deployment order, order number | A seller wallet's `order` call to a module operator's order contract: one machine with one miner release at one hosting provider. The order contract numbers its orders 1, 2, 3, …; the module operator and the number name one order (R2). |
| deployment answer | The deployment module's signed result of one order: the `DeployCert` on success, or the error code, the step and the console IDs on failure (T §22.6). |
| release, measurements | A release is one admitted version of the deployment module and the miner. Its measurements are the hashes a TEE report shows for that code. |
| collateral | The chip vendor's certificates and revocation lists that a report is checked against. |
| VLEK, `CSP_ID` | An SNP report signed with a cloud provider's key instead of the chip's own key; `CSP_ID` names that cloud provider. |
| provider policy A | The check policy of T §20.3. |
| owner binding | The miner's signed statement that this seller wallet owns it (T §9.2). |
| registration | The miner's key, the hash of the seller program's TLS key and the expiry, stored in the seller wallet after a passed report (W3). A deployment module's registration is its module operator, its release id and `nitro_epoch`, stored in the module's wallet without an expiry (W3). |
| inference request | One OpenAI Chat Completions call of the buyer's application: `POST /v1/chat/completions` with `model` (the canonical model name), `messages` and, if the application wants them, `max_tokens` and `stream`. The buyer client passes the body to the seller unchanged, except that it always asks for a stream (C0). In this document "request" always means this inference request. |
| session, session key | The calls of the buyer's application that belong together, such as the turns of one chat. The buyer client maps a call to its session by the session key (C7). |
| deal | One stream contract: one session of a buyer with one seller and one provider. It holds money ahead of the session's requests and serves them until it closes (S5). |
| request number `n` | The number of a request in its deal: 1, 2, 3, …, chosen by the buyer client and sent in `Tee-Request` (C8). The pair (stream address, `n`) names one request (G1). |
| offer | A seller's prices for one (model, canonical HTTPS provider endpoint), that exact endpoint and the offered context length, signed in its TEE by the miner key (G10). Within one book the offer is identified by (seller wallet, provider id) and lives the offer lifetime, 20,000 s at the start. |
| provider endpoint / provider id | Canonical public HTTPS base URL in T §4. In the native compact index and bounded events only, provider id is the derived raw 32-byte SHA-256 of those exact URL bytes, never a chosen slug or registry entry. The Book retains and exposes the actual readable URL in the signed offer and freezes it in S1; C1 opens it from authenticated native input/state. |
| model parameters | The provider's actual discovered API model identifier and available metadata, the offered context length and actual supported limits (T §4/11.3). No on-chain model catalogue. Unavailable metadata is unknown. |
| inference provider | Any operator-selected canonical HTTPS endpoint compatible with the measured adapter, with verified TLS, actual usable model, valid response/usage format and demonstrated capacity. No centrally admitted provider or model list. TLS authenticates the endpoint, not weights, provider-internal execution, billing or protected processing. Hosting console/release admission under K3 is separate. |
| tuning values | The values `PAUSE_THRESHOLD`, `RECOVERY_SHARE`, `DEAL_AHEAD` and `RANK_WINDOW` of the buyer client, held by the parameters contract (N2) and changed after live runs (§7). |
| certificate, status | The miner's signed record of one inference request, TMU3 (T §12.3), signed in the seller's TEE. Status 1 is an answer, 2 a probe, 3 busy, 4 refused before the first token, 5 failed after the first token, 6 an answer with a malformed tool call, paid like 1. Its `code` is the HTTP status of the outcome (T §12.3). |
| probe | A short non-billable test inference request to check the actual provider channel, with bounded concurrent groups under T §10.9. The miner retains its receipt. Seller offers only within still-valid demonstrated capacity (P8); a pending or failed higher trial authorizes no extra sales, and the market never sees probe certificates. |
| failure | A seller-side failure of a request, as a router counts it: a 5xx error, a setup error of the seller's provider access (`401`, `402`, `404`, `405`, `408`, `410`, `421`, `423`, `424`, `426` and `498`), no connection or no answer, no first token within T (C4), a deal that ended without its endpoint handover (S5), or a break after the first token. `400`, `413`, `422`, `403`, `451`, `499`, `429` and status 3 (busy) are not failures. For C1, each failure counts for the offer identified by the deal's seller wallet and provider id. C1, C4 and the probe of the miner (T §10.9) cite this list. |
| rank | An offer's uptime over the last `RANK_WINDOW`: the share of requests of its deals that did not fail (C1). |
| reserve | The most one inference request can cost at the seller's prices (G3). |
| deal money | The SHELL the buyer sends into a deal through the book: its first money with `order`, and each top-up with `next` (G8). |
| free money | The money of a deal that no paid invoice and no admitted request uses yet (G8). |
| commission | The deal's `commission_bp` hundredths of a percent of each paid invoice's amount (0.5 % at the starting value), paid by the deal to the book with `closed` (G8, S3); deal money that is not spent carries none. |
| native network costs | Actual committed native execution, delivery, reserve, returned value and rent under G6/G8, kept distinct from a documented fixed tariff under G6. |
| handover backing | Seller's funded backing for one deal under G6/G8/B5; returned net of the approved fixed outgoing funding of its `receive` (G6) after the signed handover, or used to protect the buyer's principal under S5 if no handover. |
| shared contracts | The contract with the deployer and miner code, the three verifier contracts, the mining root contract, the parameters contract, one of each, and the order contracts, one per module operator. |
| DApp, GOSH DApp, `owner_id`, package ids | A DApp is an AVM application zone; its id is the `account_id` of the contract whose external deploy created it (K1), and only a contract of a DApp deploys another one into it. The GOSH DApp holds the contracts GOSH deploys; its id is the `account_id` of the GOSH multisig. Each user's wallet and each book has its own DApp, and a book's stream contracts live in the book's DApp. Use the existing AVM routing and reserve rules under G6; the application does not classify paid or local-free routes. `owner_id` is an input of the address formula and gives no control. A package id is the stable identity of the published package (K2). A K4 code selection in that package keeps its package id and the accounts' K1 addresses. |
| SHELL base unit | The smallest unit of SHELL. |
| ingress nonce | A number in each signed message that must be larger than the last one this wallet accepted. |
| `config` | The seller's settings for the seller program: the seller's prices for each configured (model, canonical provider endpoint), the seller's private endpoint and the collateral key. The seller, not the TEE, writes it and sends it to the miner through the operator API (P2). |
| first token | The first content event of an answer. Every answer to the buyer client is a stream (C0), so every request has one. |
| T | The stall threshold: the miner gives up when no token comes for longer than T from sending the request to the provider (T §10.6). The buyer client waits T from its own connection or, on a kept connection, from its request (C4). |

## 3. Calls

The last column says how the message is signed in the TEE when it carries a seller's responsibility (introduction):
"report" for the hardware's attestation report, "binding" for the miner's owner binding, "TMU3" for a request
certificate, "offer" for the miner's offer signature (G10), "handover" for the miner's encrypted endpoint signature (T §10.11), "answer" for the deployment module's signed deployment
answer (T §22.6), and "none" for a message that carries no seller's responsibility.

| # | who -> whom | call | what happens | TEE signature |
|---|---|---|---|---|
| 1 | GOSH multisig, or the contract itself with an empty body (K3) -> contract with the deployer and miner code | `add` | A new release is recorded, or its admissions continue (K3). | none |
| 2 | contract with the deployer and miner code -> verifier contract, and the GOSH multisig's order contract; module operator -> its order contract | `admit` | The verifier contract learns the measurements of the new release; the order contract learns the admitted miner release ids. | none |
| 3 | wallet -> verifier contract | `challenge` | The verifier contract gives the caller a fresh one-time number for its next report. | none |
| 4 | any account (an internal message with SHELL) -> SNP or TDX verifier contract | `prepare_collateral` | The platform certificates are checked once and kept for later reports. | none |
| 5 | wallet -> verifier contract | `verify` | The report is checked against the one-time number. | report, binding |
| 7 | verifier contract -> wallet named in the owner binding, or the deployment module's wallet | `verified` | The wallet stores or renews its miner's registration, or stores its module's registration. | report, binding |
| 8 | seller program, with the seller's key (external message) -> new spot order book, at its address funded with its start balance | deploy | The book of any valid (model, flags=0) is created in its own DApp. | none |
| 9 | seller wallet -> spot order book, with money | `sell` | The offer signed by the miner key is stored with the wallet's registration for its exact signed provider endpoint in this book; its money adds to that offer's handover funds. | offer |
| 10 | seller wallet -> spot order book | `withdraw` | The sender's offer for the named provider id is deleted and its handover funds return to the seller wallet. | none |
| 11 | buyer wallet -> spot order book, with money | `order` | The buyer opens a deal at the terms of the offer identified by the seller wallet and provider id and brings its first money; that offer gives the deal its handover fee. | none |
| 12 | spot order book -> new stream contract, with money | deploy | The deal is created with the selected offer's exact provider endpoint in its terms and holds its money. | none |
| 13 | seller wallet -> stream contract | `invoice` | The seller wallet is paid for the tokens of request `n`; the rest of the money stays in the deal. | TMU3 |
| 14 | buyer or seller wallet -> stream contract | `refusal` | The seller refused request `n`; nothing is paid. | TMU3 |
| 15 | stream contract -> spot order book, with the commission of a paid request | `closed` | The book learns how request `n` ended. | none |
| 16 | stream contract -> seller wallet | `paid` | The seller wallet learns the paid work of one small mining epoch of the deal. | none |
| 17 | buyer wallet, the seller wallet with the reason `key_change`, or anyone after `STREAM_IDLE` or after the closing time -> stream contract | `close{reason}` | The first `close` stops the deal; after the closing time, a second `close` from anyone settles the original buyer and seller entitlements under S5/S9. | none |
| 18 | key holder (signed external message) -> wallet | `send` | The wallet sends one message on its key holder's behalf and emits `tee.wallet.sent`. | none |
| 19 | anyone -> any contract of the market, with money | `receive` | The account's balance grows. | none |
| 20 | buyer wallet -> spot order book, with money | `next` | The buyer tops up an open deal; the book forwards all of it. | none |
| 21 | spot order book -> stream contract, with money | `fund` | The deal's money grows. | none |
| 22 | stream contract -> spot order book, with the rest of S5 if any | `ended` | The book learns that the deal closed and whether it had its handover. | none |
| 23 | retired in endpoint market; historical packages only | `set_pair` | No effect or authorization in the new compatible market. | none |
| 24 | retired in endpoint market; historical packages only | `set_providers` | No effect or authorization in the new compatible market. | none |
| 25 | GOSH multisig -> parameters contract | `set_tuning` | The tuning values are replaced. | none |
| 26 | GOSH multisig -> verifier contract | `set_times` | The one-time number lifetime and the registration lifetime of that verifier contract are replaced. | none |
| 27 | GOSH multisig -> parameters contract | `set_market` | The current market values are replaced and published (N4). | none |
| 28 | retired in endpoint market; historical packages only | `book_values` | No effect or authorization in the new compatible market. | none |
| 30 | seller wallet -> order contract, with money | `order` | The order contract takes the price, numbers the order and publishes it. | none |
| 31 | module operator -> its order contract | `set_hosting` | The list of hosting providers, each with its number and its price, is replaced. | none |
| 32 | deployment module's wallet -> Nitro verifier contract | `deploy_answer` | The Nitro verifier contract checks the module's signed answer to one order. | answer |
| 33 | Nitro verifier contract -> seller wallet that placed the order | `deploy.order.success` or `deploy.order.failure` | The seller wallet receives the checked answer: `deploy.order.success` with the `DeployCert` ends the order, and the wallet keeps its machine (W6); `deploy.order.failure` reports one failed attempt with its step and console IDs, and the order stays open. | answer |
| 34 | module operator -> its order contract | `transfer` | The order contract sends the money of the orders to its module operator. | none |
| 35 | seller wallet -> stream contract | `handover` | The encrypted endpoint, signed by the miner, is published for the buyer, and unused original seller backing returns under S9; a later `handover` publishes a new endpoint and returns nothing. | handover |
| 36 | retired in endpoint market; historical packages only | `set_book` | No effect or authorization in the new compatible market. | none |
| 37 | retired for new compatible verifier selections | historical `policy_announce` | Historical events remain readable; K4 publishes the selected code identity in the successful upgrade itself. | none |
| 38 | GOSH multisig -> contract with the deployer and miner code | `retire` | A miner release is set to leave the admitted list at `retire_at`. | none |
| 39 | retired in endpoint market; historical packages only | `request_market` | No effect or authorization in the new compatible market. | none |
| 40 | contract with the deployer and miner code -> verifier contract, and the GOSH multisig's order contract; module operator -> its order contract | `retire` | The verifier contract and the order contract learn the `retire_at` of a miner release. | none |
| 41 | GOSH multisig -> verifier contract, contract with the deployer and miner code, order contract or mining root contract | `lock_code` | The code of that contract cannot change any more (K4). | none |
| 42 | anyone -> spot order book | `reclaim` | The money of an order whose deploy failed returns to the buyer wallet and the seller wallet. The caller supplies the counter and the provider-bearing terms (B14). | none |
| 43 | seller wallet -> its Boosts contract, with money | `boosts.paid` | The Boosts contract records that work. | none |
| 44 | AVM -> account requesting callback (G11) | original effect's registered callback handler | Apply authenticated success or refusal under G11 and the requesting rule. | none |
| 45 | retired in endpoint market; historical packages only | `market.listed` | No effect or authorization in the new compatible market. | none |
| 46 | retired in endpoint market; historical packages only | `market.delisted` | No effect or authorization in the new compatible market. | none |
| 47 | GOSH multisig -> Parameters | `set_book_code` | Publish the approved same-package Book selection and hash (K4/N4). | none |

### 3.1 Events

Except for the internal `tee.params.market` and `tee.params.book_code` events (N4), every contract emits an `ExternalEvent` (AVM `event-log.md`) for each state change that the seller
program, the buyer client or the deployment module needs, or that an observer of the market reads, such as the admitted releases, the
active deployment modules and the paid work; every action a contract performs for its caller emits one, so its outcome can be read, and so does each refusal of a message it sent that the AVM reports to it (G11); events are committed only when the execution succeeds. The seller program, the seller's client, the buyer client and the deployment module read these events from a Block
Manager of the network (introduction), including the internal `tee.params.market` event, with its query `blockchain { avm_events }` and the filters they need
(`src_dapp_id`, `src_account`, `event_name`). A program pages each query in ascending `chain_order` until a page has
no next page, resumes it after the last `chain_order` it read from that query (`after`), and starts a query
without one at its first row. It applies a row only when the row's `src_dapp_id` and `src_account` are those of the
contract that its rule names as the emitter; a row whose `fields` do not have the form that its rule fixes is
skipped, and the other rows read with it are applied. A read of its event view first takes the Block Manager's
newest block (`blockchain { blocks(last: 1) }`) and then the events; that block is the read's newest block, for the
lag of the view (P10, D1) and the guest clock (P13). A read of one event, such as the seller program's read of a
deal it does not know yet (P10), takes the rows after the view's last `chain_order` of that query, moves no cursor,
and its newest block is the block of its newest row. A row's block is its `block_id`, and the block's time is the
row's `time`, the AVM block time in whole seconds, the same as that block's `gen_utime`; in the milliseconds of P13
it is that value times 1,000. A Block Manager that is behind or does not answer only lets the view lag (P10, C11,
D1). The Block Manager serves the events of finalized blocks only, and a program takes them as served over its
authenticated TLS connection. It trusts the AVM SDK and the checks that the SDK itself makes; it follows no BK set
and checks no block signature. Where a rule needs the inbound message of an event's transaction, or the event's exact
record, the program reads the event's block from the same Block Manager and opens it with the AVM SDK, whose check of
the block must hold that event and that message. An event whose block or
message the program cannot obtain, or whose check fails, is not acted on, as after a failed read. Every event carries the
contract's address in its envelope and as its one topic. The sole Sandbox discovery exception is tee.sandbox.order_created: exactly two topics, its full order address and pinned order package id; event class = u64le(BLAKE3(ASCII exact event name)[0..8]) under GOSH Sandbox §2/S7. Other event classes retain their emitter conventions. Unless its rule says otherwise, a field that is an address has
its 64 bytes `dapp_id ‖ account_id`, of the AVM kind `Address` or `Data`; a key, a hash, a signature, JSON and ASCII text
are `Data`, a number is `U64`, an amount of money `U128`, and true and false are the numbers 1 and 0; several numbers in
one field are u64 big-endian. Each event must fit the AVM 500-byte aggregate limit, including its topic, event name, field names and values.

| `event_name` | emitted by | fields |
|---|---|---|
| `tee.release.added` | contract with the deployer and miner code | `snapshot_hash`, `module_release_id` (the releases come as `tee.release.admitted`) |
| `tee.release.retiring` | contract with the deployer and miner code | `release_id`, `retire_at` (the chain time at which the release leaves the admitted list, K3) |
| `tee.release.admitted` | contract with the deployer and miner code | `release_id`, `platform` (`snp`, `tdx` or `nitro`), `measurements_sha256` (the SHA-256 of the exact `measurements` bytes of that release's `admit`, K3); one event per admitted release |
| `tee.challenge` | verifier contract | `caller`, `nonce`, `expires_at` |
| `tee.verifier.times` | verifier contract | `challenge_s`, `registration_s` (its new values, V11) |
| `tee.code.selected` | verifier contract | `selected_code_id`, `code_hash` (bytes32 each; successful native K4 selection and bound policy opening). Historical `tee.policy` retains its original encoding. |
| `tee.code.locked` | verifier contract, contract with the deployer and miner code, order contract, mining root contract | `selected_code_id` (32 bytes, the code that stays, K4) |
| `tee.verify.result` | verifier contract | `caller`, `code` (0 for a passed report) |
| `tee.collateral` | SNP or TDX verifier contract | `caller`, `cache_key`, `expires_at` (the entry of a `prepare_collateral`, V4) |
| `tee.verified` | verifier contract | `wallet`, `miner_pubkey`, `hw_identity` (SNP chip id, TDX PPID / platform id, empty for Nitro), `expires_at` (V5) |
| `tee.module.active` | deployment module's wallet | `module_pubkey`, `release_id`, `operator` (the module operator's account id), `nitro_epoch` (W3) |
| `tee.machine` | seller wallet | `hw_identity`, `nitro_epoch` (the machine of a `deploy.order.success`, W6) |
| `tee.registration` | wallet | `wallet_pubkey`, `miner_pubkey`, `tls_spki_sha256`, `platform` (`snp` or `tdx`), `release_id`, `issued_at`, `expires_at` |
| `tee.received` | wallet | `from` (the sender's address; 64 zero bytes for an external message), `amounts` (bytes: for each currency of the message its id, u32, and its amount, u128, little-endian; at most 16 in one event) (W2) |
| `tee.wallet.sent` | wallet | `nonce` (u64), `to`, `value` (one executed `send`, W1) |
| `tee.deal.ended` | wallet | `refunded` (u128), `stream` (full address); emitted after an authenticated `deal_ended` notification from the deal's stream |
| `tee.call.failed` | wallet | `to` (full address), `nonce` (original W1 ingress u64), `status` (native u64); method from exact original signed input, G11. Historical wallet method-only event is read-only. |
| `deploy.order` | order contract | `order`, `wallet` (the seller wallet that placed it), `provider` (its number), `name` (its provider id, T §22), `release_id`, `price` |
| `deploy.result` | Nitro verifier contract | `order`, `wallet`, `operator`, `attempt`, `kind`, `step`, `code`, `machine_id_sha256`, `image_id_sha256`, `answer_sha256`, `failed_ids` (V10, T §22.6); one summary per attempt; a success ends the order |
| `deploy.success` | Nitro verifier contract | `order`, `wallet`, `operator`, `deploy_cert`, `address` (V10, T §22.6); the seller's client reads the endpoint |
| `miner.order.hosting` | order contract | `hosting` (the new list of hosting providers, R1) |
| `tee.book.created` | spot order book | `model_hash` (bytes32), `flags` (u64), on successful canonical Book Init (B13). |
| `tee.book.delisted` | historical Book only | historical listing event; no new listing state |
| `tee.offer.stored` | spot order book | `seller_wallet`, `wallet_pubkey`, `miner_pubkey`, `tls_spki_sha256`, `prices`, `provider`, `context_length`, `signed_at`, `offer_sig`, `expires_at`; provider is raw Data32 endpoint digest, exact endpoint from linked v3 sell |
| `tee.offer.deleted` | spot order book | `seller_wallet`, `provider`, `signed_at`; provider is raw Data32 |
| `tee.stream.deployed` | spot order book | `terms` (the packed deal fields with provider digest and stream account id of B5; open full original endpoint from native S1 or retained original record) |
| `tee.stream.handover` | stream contract | `enc`, `ciphertext`, `miner_sig` (S9); the stream is the event's address; the newest event of a deal holds its endpoint |
| `tee.stream.funded` | stream contract | `amount` (the deal money that came in; at `init`, without the handover fee) |
| `tee.stream.refunded` | stream contract | `amount` (the money of a `fund` that it sent back, S7) |
| `tee.stream.topped_up` | stream contract | no fields; emitted by `receive` after a valid empty JSON body; the incoming SHELL can cover execution and storage without changing deal accounting |
| `tee.stream.closing` | stream contract | `ends_at` (the end of the closing time), `reason` (S5) |
| `tee.request.closed` | spot order book | the result of one request: `stream`, `n`, `seller_wallet`, `status`, `code`, `input`, `cached`, `output`, `first_token_ms`, `generation_ms`, `amount`, `commission` (u128, the actual SHELL attached by the stream to the Book report, excluding native FUEL reserves and fees); the one result event of a request |
| `tee.stream.ended` | spot order book | `stream`, `seller_wallet`, `handover` (false when the deal ended without its endpoint handover, S5) |
| `tee.stream.failed` | spot order book | `stream`, `amount` (the stream contract that was not created and the money that came back, B5) |
| `tee.stream.reclaimed` | spot order book | `stream` (that money is paid out, B14) |
| `tee.wallet.boosts_dropped` | seller wallet | `stream`, `amount` (a work delivery that is lost because the wallet cannot pay the rent of the Boosts contract, W7) |
| `tee.boosts.paid` | Boosts contract | `stream`, `model_hash` and the `totals` of S10: `mining_epoch`, `input`, `cached`, `output`, `amount`, `commission`, `paid_n`, `refused_n` (M3) |
| tee.params.pair | Parameters | historical only; no provider/model/book authorization in new packages |
| tee.params.provider | Parameters | historical only; no provider/model/book authorization in new packages |
| `tee.params.tuning` | parameters contract | `tuning` (the new tuning values) |
| `tee.params.market` | parameters contract | `market` (the initial or new market values, N2, N4); internal event |
| `tee.params.book_code` | parameters contract | `selected_code_id`, `code_hash` (Data32 each); internal event (K4/N4) |
| `tee.params.book` | parameters contract | historical only; no provider/model/book authorization in new packages |

### 3.2 Error codes

This is the one list of error codes of the whole system: the market contracts, the verification core, the miner,
the seller program and the deployment module. No other section assigns a code; the rules and the technical
specification only name codes from here. Each name has one meaning everywhere it appears. A name is one AVM status
in every contract that returns it and one HTTP status in every API that returns it, and no number has two
meanings in the same field. A new code is added here first, in the range of its component, and never reuses a
number or a name, also after it is retired.

**AVM failure statuses of contracts.** A contract returns a refused call as the AVM failure status below; `0` is
success and `1`-`999` are reserved by the AVM. A refusal commits no state, event or outbound message, unless its
rule says otherwise (V5). The AVM reports the status to the sender in the callback of the refused message when
the sender asked for it; the sender then emits a failure event with that status (G11). The hundreds give the
component; `1000`-`1099` are the codes shared by every contract.

| Status | Name | Returned by | Meaning |
|---|---|---|---|
| 1001 | `unauthorized` | every contract | the sender or signer is not the one the rule admits |
| 1002 | `malformed` | every contract | the body or a value is not of the form its rule fixes |
| 1003 | `not_active` | book, stream contract, wallet | the registration of the seller, or of the deployment module, is absent or expired |
| 1004 | `full` | verifier contracts, book, parameters contract, order contract, contract with the deployer and miner code, mining root, proposal, Boosts | no room in bounded native state, or checked proposal tally/counter/decision arithmetic cannot represent the result |
| 1005 | `not_ready` | book, proposal, Boosts | `sell` or `order` has no valid market snapshot (B13); a proposal is not yet due for finalization or is waiting for its original Root population callback. A vote authorization or required migration key is unavailable, or the same Boosts already has a reclaim in flight |
| 1006 | `closed` | stream contract, book, proposal, Boosts | the request number is used, the deal is closing or done, it has no handover, or the book holds no money of a failed deploy for it; a Boosts purchase is closed, the ballot arrived at or after the proposal deadline, or the proposal result's application is pending or already confirmed |
| 1007 | `not_covered` | book, wallet, stream, mining root, proposal, Boosts | the deal's money does not cover the fee and the worst-case request, or an offer's funds hold less than one handover fee (book); a separate required business funding obligation is not covered (wallet, W5); AVM alone checks ordinary signed-send affordability; a first handover's positive backing payout cannot fund the approved fixed outgoing funding of its `receive` (stream, S6); required proposal creation, population, result, vote/reclaim reply or Boosts operation funding is missing |
| 1101 | `no_challenge` | verifier contracts | no unused, unexpired challenge of this caller |
| 1103 | `bad_answer` | Nitro verifier contract | the deployment answer or its module fails V12 |
| 1200 + n | the `VerifyError` name | verifier contracts | the verification core refused with `VerifyError` number n (table below) |
| 1301 | `no_offer` | book | the offer for the named seller wallet and provider id is absent or expired |
| 1302 | `terms_changed` | book | the offer's prices or context differ from the order |
| 1303 | `bad_offer` | book | the miner's offer signature or its time is invalid (G10) |
| 1401 | `bad_cert` | stream contract | the TMU3 certificate fails S2 or S4 |
| 1402 | `not_expired` | stream contract | the deal cannot be closed yet (S5) |
| 1404 | `bad_handover` | stream contract | the handover's miner signature fails S9 |
| 1601 | `bad_binding` | wallet | the registration binding fails W3 |
| 1602 | `bad_manifest` | wallet | the key manifest lacks or misstates the wallet or TLS key (W3) |
| 1603 | `no_provider_evidence` | wallet | no accepted provider evidence for the hardware (W3) |
| 1801 | `underpaid` | order contract | the attached value is below the hosting price |
| 1802 | `not_admitted` | order contract | the release id is not admitted |
| 1803 | `unknown_provider` | order contract | no hosting entry with that number |
| 2001 | `mint_unavailable` | Mining root | a mining-root build without the native system-mint surface refuses a positive reward mint; a root whose executing selected code is not the designated NACKL system minter is rejected by native mint designation; native error mapping and shellnet execution require qualification |

Statuses `1102` and `1403` are retired; the HTTP name `pending` is retired. Ranges without codes yet: `1500` Boosts contract and mining root contract, `1700` parameters contract, `1900` code-store contract. The
event `tee.verify.result` carries `code` `0` for a passed report and the status above for a refusal.

**Verification core.** The shared verifier (T §7.3) returns `VerifyError` with these numbers; its JSON form carries
the name. A verifier contract returns or records `1200 + n`.

| n | Name | n | Name |
|---|---|---|---|
| 1 | `malformed_input` | 8 | `invalid_snp_evidence` |
| 2 | `input_too_large` | 9 | `policy_rejected` |
| 3 | `unsupported_evidence` | 10 | `measurement_rejected` |
| 4 | `invalid_context` | 11 | `release_rejected` |
| 5 | `invalid_manifest` | 12 | `provider_rejected` |
| 6 | `invalid_binding` | 13 | `invalid_nitro_evidence` |
| 7 | `invalid_tdx_evidence` | 14 | `expired_evidence` |

**HTTP codes of the miner, the seller program and the deployment module.** The body is the error form of T §8.2;
its `code` is the name below with the HTTP status below.

| HTTP | Name | Returned by | Meaning |
|---|---|---|---|
| 400 | `malformed` | miner, seller program, module | invalid JSON, a parameter or an extra field |
| 400 | `bad_secret` | miner, module | the secret cannot be decrypted or its plaintext is invalid |
| 401 | `bad_signature` | miner, seller program, module | invalid operator, owner or buyer signature |
| 401 | `unknown_deal` | seller program | no valid deal of this seller and buyer |
| 402 | `not_covered` | seller program | the deal's free money does not cover the request |
| 403 | `peer_rejected` | miner | in a handoff, the other instance's evidence fails, its release is not admitted, or its `sign` is not the expected one, or the critical-change rules refuse the handoff (T §6.2) |
| 404 | `not_found` | miner, seller program, module | no such method, profile, receipt, data, tool state, provider or release, or, at a recheck, no order of the module operator that delivered the machine (T §22) |
| 409 | `no_operator` | miner, module | the owner is not bound yet |
| 409 | `operator_set` | miner, module | an owner is already bound: a different binding, or an import into a bound instance (T §6.2) |
| 409 | `stale_seq` | miner, module | `seq` is not greater than `last_seq` |
| 409 | `stale_nonce` | miner, module | the recheck or import nonce is not the current one |
| 409 | `unsupported` | miner, module | the plugin does not support the operation, or the instance does not seal (T §6.1, §9.4) |
| 409 | `measurement_mismatch` | module | the machine's authenticated measurement or release is not the requested one |
| 410 | `closed` | seller program | the request number is used, or the deal is closing or has no handover |
| 413 | `too_large` | miner, seller program, module | the body or request is larger than its limit |
| 422 | `model_not_enabled` | miner | the model is not in the profile |
| 422 | `rejected_by_plugin` | miner, module | the plugin rejected the request |
| 429 | `busy` | miner, seller program | the limit of concurrent requests is reached |
| 500 | `internal` | miner, module | a program error, including a plugin that breaks its rules |
| 502 | `provider_error` | miner, module | a connection or TLS error, a refusal by the provider or console, or a provider response with a `Content-Encoding` other than `identity` or a `Transfer-Encoding` other than `chunked` (T §10.6, step 7) |
| 502 | `policy_rejected` | module | the policy admits the host of none of a deployment attempt's machines (T §22.2) |
| 502 | `peer_error` | miner | in a handoff, the other instance did not answer or answered wrongly (T §6.2) |
| 503 | `not_ready` | miner, seller program, module | not ready yet: no session, or the seller's clock, registration, event view, state store or terminal-record retention, or no policy body (T §6.1, §9.3, §15) |
| 503 | `attestation_unavailable` | miner, module | the attestation source did not respond |
| 504 | `provider_timeout` | miner, module | the provider or console did not respond in time |

**Terminal stream errors** (T §10.6 step 11) use the names `stalled` (a stall), `provider_error` and
`decode_error` (a decoder error) in the stream's error event.

**Deployment answers** (T §22.6) carry as `code` one of `not_found`, `not_ready`, `bad_secret`,
`rejected_by_plugin`, `provider_error`, `provider_timeout`, `measurement_mismatch`, `policy_rejected`, `internal`, with the meanings
above, or `restarted`: the module was interrupted during this attempt and answers it after its restart.

**Other numbered fields** are not error codes and share no field with them: the TMU3 certificate status (1 answer,
2 probe, 3 busy, 4 refusal before the first token, 5 refusal after it, 6 answer with a malformed tool call; T
§10.8), its `code` (the HTTP outcome) and the deployment step (0 request to 5 stop; T §22.6).

## 4. Scenarios

Every call of a seller or a buyer goes through its wallet (call 18). Reads of events from the blockchain
are drawn as notes.

### 4.1 A new GOSH release

```mermaid
sequenceDiagram
    participant G as GOSH multisig
    participant K as Contract with the deployer and miner code
    participant V as Verifier contracts
    participant R as Order contract of the GOSH multisig
    G->>K: add the new release
    K->>V: admit the release's measurements
    K->>R: admit each miner release id
```

1. GOSH builds the new deployment module and miner release and publishes their measurements.
2. The GOSH multisig adds the release to the contract with the deployer and miner code (call 1).
3. That contract sends each release's measurements to the verifier contract of its platform and each miner
   release id to the GOSH multisig's order contract, so it accepts only admitted releases; every other module operator
   admits the miner releases that its module can deploy in its own order contract (call 2, R6).
4. From now on the verifier contracts accept reports from machines that run this release.
5. The contract emits `tee.release.admitted` for each release; a running miner can now hand its keys to an
   instance of this release (T §6.2).

### 4.2 Miner registration

```mermaid
sequenceDiagram
    participant S as Seller program in the TEE
    participant W as Seller wallet
    participant V as Verifier contract SNP or TDX
    Note over W: the seller deployed its standard wallet and prepared the collateral
    S->>W: signed challenge
    W->>V: challenge
    Note over S: reads the tee.challenge event and gets the miner's report
    S->>W: signed verify with the report
    W->>V: verify the report
    V->>W: verified, store the registration
    Note over S: reads the tee.registration event of the wallet
```

0. Before this, the seller deployed its standard wallet; anyone who knows the public key can compute its
   address. For SNP or TDX provide valid raw collateral or, when useful or required by limits, prepare it with `prepare_collateral` (call 4) and provide the cache key in `config` (P2).
1. The seller program asks the verifier contract of its platform for a one-time number (call 3).
2. It reads the one-time number from the `tee.challenge` event and asks the miner for an attestation report that contains it.
3. It sends the report and the owner binding to the verifier contract through
  the seller wallet (call 5).
4. The verifier contract checks the report and consumes the number.
5. It sends `verified` to the wallet named in the owner binding (call 7).
6. Without VLEK, the wallet checks that the report's hardware is the machine of its latest deployment answer, or the
   one it registered on before, in the current `nitro_epoch` (W3, W6).
7. The wallet checks the binding and stores the registration until the expiry the verifier contract gives: the V6 expiry (minimum of configured registration term, authenticated collateral expiry and applicable release retirement); W3 stores it unchanged.
8. The seller program reads the `tee.registration` event of its wallet and renews it before it expires (P5).
   A renewal or a miner restart on the same machine needs no new deployment answer, because the wallet
   keeps the machine identity it proved (W3), until a critical `nitro` change raises `nitro_epoch` (K4); then the
   machine needs a new one through `recheck` (T §22).

The deployment module registers the same way through the Nitro verifier contract. Its module operator, the account
that the module's owner binding names, sends calls 3 and 5, and the contract sends `verified` to the module's own
wallet, which keeps the registration (W3). The registration has no lifetime and is not renewed; it counts until a
critical `nitro` change raises `nitro_epoch` (V8).

### 4.3 An open Book takes offers

1. The owner provisions the chosen provider endpoint and their own credential through T §9.4 and chooses discovered models, prices and desired deal slots in seller/config. No multisig/provider/model approval.
2. The seller computes the canonical K1 Book for the exact API model and flags=0. When absent, fund only the native Init and required storage/execution under G6 and deploy with the seller's key (P7); verify successful canonical Init. No membership message or listing query.
3. For each usable selected model/endpoint with actual P8 reserved capacity, the measured miner verifies the actual TLS endpoint, signs the G10 offer including its exact URL and the seller's prices/context, and the wallet sends sell with W4 registration. The Book verifies, stores and exposes the readable endpoint and its signed offer; renew/withdraw under P8. Buyer chooses endpoints independently.


### 4.4 The first request of a session: answer and payment

```mermaid
sequenceDiagram
    participant A as Buyer application
    participant C as Buyer client
    participant BW as Buyer wallet
    participant B as Spot order book
    participant D as Stream contract
    participant S as Seller program in the TEE
    participant SW as Seller wallet
    A->>C: POST /v1/chat/completions (model, messages)
    Note over C: no open deal for this session key
    C->>BW: signed order
    BW->>B: order with the first money
    B->>D: create deal D with the money and the offer's handover fee
    S->>SW: signed, encrypted endpoint for deal D
    SW->>D: handover; the handover fee returns to the seller wallet
    Note over C: deal D checked and its endpoint decrypted (C2)
    C->>S: the request body over TLS, request 1 of deal D
    Note over S: admits request 1 from its own state of deal D
    S-->>C: the answer
    S->>SW: signed invoice for request 1
    SW->>D: invoice with the wallet's registration
    D->>SW: payment for the tokens used
    D->>B: request 1 closed, with the commission
```

1. The buyer's application sends one inference request, a chat completion call `POST /v1/chat/completions` with the
   model and the messages, to the buyer client.
2. The buyer client finds the call's session key (C7). It has no open deal for that key, so it chooses one offer
   for a seller wallet and provider id from the model's book (C1) and orders a deal at once at that offer's prices and on its other terms with its first money (call 11, C2).
3. The Book consumes one signed frozen slot_backing allotment and creates the Stream with the buyer's actual funding net of its native Book-side costs and that seller backing (B4/B5).
4. The seller program sees the deal's `tee.stream.deployed` event and sends the endpoint, encrypted to the buyer and
   signed in its TEE, through the seller wallet (call 35, P16). The stream contract checks the miner's signature,
   publishes it and returns the original unused seller backing net of the approved fixed outgoing funding under S9; no duplicate return.
5. The buyer client checks the deal and decrypts the endpoint (C2). The order and the handover take two blocks.
6. The buyer client sends the inference request to the deal's seller over TLS as request 1, signed with the
   one-time buyer key whose public part it put in the order (G2, C3, C8).
7. The seller program admits request 1 at once from its own state of the deal, which it follows in the background
   (P10), and passes the inference request to the miner.
8. The answer streams back to the buyer client, which returns it to the application as a stream or, if the
   application did not ask for one, as one JSON answer (C0).
9. The seller wallet sends the miner's certificate as the invoice for request 1, with its registration (call 13).
10. The stream contract pays the seller wallet for the tokens used and sends the commission with `closed` to the
   book (call 15, S3). The rest of the money stays in the deal for the next requests.
11. The book publishes the result at once in a `tee.request.closed` event (B6). The buyer client matches its
    stream to the deal's `tee.stream.deployed` terms and counts the result for the resulting (seller wallet, provider id)
    offer (C1).
12. At the deal's first accepted call of a later small mining epoch, or at its end, the stream contract reports the paid
   work to the seller wallet, which passes it to its Boosts contract (calls 16 and 43, S10, W7, M3).

Only the first request of a session waits, for its order and its handover (C2); the later requests of the session
go to the open deal at once (4.8).

### 4.5 The seller refuses

```mermaid
sequenceDiagram
    participant C as Buyer client
    participant S as Seller program in the TEE
    participant SW as Seller wallet
    participant D as Stream contract
    participant B as Spot order book
    C->>S: request n
    S-->>C: refused, with a signed certificate
    S->>SW: signed refusal for request n
    SW->>D: refusal
    D->>B: request n closed as refused
    Note over D: nothing is paid, the money stays in the deal
```

1. The seller cannot serve request `n`, for example because the provider rejects its body.
2. It answers with an error and a refusal certificate signed in its TEE.
3. The seller wallet sends the refusal to the stream contract (call 14); the buyer client may send
   the same certificate, in the background (C5).
4. The stream contract records request `n` as finished and tells the book, which publishes the result at once
   (B6). Nothing is paid, and the money stays in the deal for the next requests.
5. The error goes to the application unchanged, and the deal stays open (C4). Only the failures of C4 before the
   first token, and `429`, move the session to another offer (4.6).
6. Buyer clients rank offers by the results the book publishes (C1): a failure (status 5, or status 4 with a
   failure `code`) lowers the rank of the offer used for the request. Busy (status 3) and the buyer's own errors,
   such as `422`, leave the rank unchanged.

### 4.6 The buyer switches to another offer

```mermaid
sequenceDiagram
    participant C as Buyer client
    participant S1 as Seller endpoint of the first offer
    participant S2 as Seller endpoint of the second offer
    participant B as Spot order book
    participant D1 as Stream contract 1
    participant D2 as Stream contract 2
    C->>S1: request n in deal 1
    Note over C: 429 or a failure before the first token
    C->>B: order deal 2 from the second offer, through the buyer wallet
    B->>D2: create deal 2
    S2->>D2: handover of the endpoint, through the selected offer's seller wallet
    C->>S2: the same request as request 1 of deal 2
    S2-->>C: the answer
    Note over C,D1: in the background
    C->>D1: close deal 1, through the buyer wallet
```

1. Before the first token of request `n`, the seller serving the first offer answers `429` or fails: a 5xx error, a setup error, no
   connection or a silent seller, or no first token within T of the connection or, on a kept connection, of the request (C4).
2. The buyer client at once chooses again (C1), excluding only the first offer's (seller wallet, provider id).
   The next offer may have the same seller wallet and a different provider id. The buyer client orders a deal
   at the selected offer's prices and on its other terms (C2) and sends the same request as request 1 when
   the deal is checked and its endpoint decrypted. Later requests of the session go to deal 2.
3. In the background, the buyer client closes deal 1 (C6). Deal 1 still
   accepts the invoice from the seller of deal 1 for its closing time after this `close` (S5), so G7 decides whether the seller of deal 1
   is paid for request `n`; the rest of deal 1's money returns to the buyer wallet after that time.
4. If no eligible offer is left, the last error goes to the application (C4).
5. After the first token there is never a move.

### 4.7 A deal closes

```mermaid
sequenceDiagram
    participant C as Buyer client
    participant D as Stream contract
    participant S as Seller program in the TEE
    participant BW as Buyer wallet
    participant B as Spot order book
    C->>D: close, through the buyer wallet
    Note over D: tee.stream.closing, invoices and refusals accepted for the closing time
    Note over S: sees the closing event and admits no new request of the deal
    Note over D: the closing time passes
    C->>D: second close, through the buyer wallet
    D->>B: deal ended
    Note over D,BW: settles original buyer and seller entitlements under S5/S9
```

1. The buyer closes a deal at any time: the buyer client closes it on a move (4.6), when the buyer closes the
   session, and after the deal's `STREAM_IDLE`, 60 minutes at the start, without a top-up, invoice or refusal. After `STREAM_IDLE` anyone
   may close it (call 17, S5), and the seller program closes such a deal of its own (P15). The buyer client sends its
   closes in the background (C6).
2. The first `close` stops the deal and emits `tee.stream.closing`. The seller program admits no new request of the
   deal once it sees this event (P10). The stream contract still accepts invoices and refusals for the deal's closing time, so an
   answer certified in that time is paid (G7).
3. After the closing time a second `close` from anyone ends the deal: the stream contract settles
   the original buyer and seller entitlements under S5/S9 and tells the book, which publishes a `tee.stream.ended` event.

### 4.8 The next request of the same session

```mermaid
sequenceDiagram
    participant A as Buyer application
    participant C as Buyer client
    participant BW as Buyer wallet
    participant B as Spot order book
    participant D as Stream contract
    participant S as Seller program in the TEE
    participant SW as Seller wallet
    A->>C: POST /v1/chat/completions, same session
    Note over C: the session key maps to an open deal, the next number is n
    C->>S: the request body over TLS, request n
    Note over S: admits request n from its own state of the deal
    S-->>C: the answer
    S->>SW: signed invoice for request n
    SW->>D: invoice with the wallet's registration
    D->>SW: payment for the tokens used
    D->>B: request n closed
    Note over C,D: in the background, when the deal's free money falls below DEAL_AHEAD request costs
    C->>BW: signed next
    BW->>B: next with the top-up
    B->>D: fund with the whole top-up
```

1. The application sends the next call of the same session. The buyer client maps it to the open deal of
   that session key (C7) and gives it the deal's next request number `n` (C8).
2. It sends the request to the deal's seller at once (C3); no message goes to the chain first.
3. The request then goes as in 4.4, steps 4 to 9, using the prices stored in the deal (S1, S3). Money left after a paid request stays in the deal.
4. In the background, the buyer client keeps the deal's free money ahead of its requests: when its count falls below
   `DEAL_AHEAD` request costs, it tops the deal up to `2 × DEAL_AHEAD` request costs with `next` (call 20, C10). The book forwards all of it
   to the same stream contract with `fund` (call 21), which restarts the 60 idle minutes (S7).

### 4.9 The GOSH multisig changes a parameter

```mermaid
sequenceDiagram
    participant G as GOSH multisig
    participant P as Parameters contract
    participant S as Seller program in the TEE
    participant C as Buyer client
    participant V as Verifier contracts
    G->>P: set_tuning or set_market
    Note over P: emits tee.params.tuning or tee.params.market
    G->>V: set_times
    Note over V: emits tee.verifier.times
    Note over S: reads the event in the background, applies economics to subsequent offers
    Note over C: reads the event in the background and uses the new values from then on
```

1. After live runs, GOSH changes set_tuning or set_market (N3), or set_times (V11). Existing economics/security governance is unchanged.
2. Contracts publish N4/V11; Book reads current numeric market under B13.
3. Seller changes provider endpoints or models only via its own authenticated local grant/config and actual qualification (T §§4/9.4/10.9); no chain listing event or permission.
4. Buyers apply new numeric tuning; existing deals retain their endpoint, prices, context and S1 terms; registration retains actual expiry.


5. For market integration acceptance (T §18, item 9), publish new `market` values. A `sell` or `order` whose
   snapshot cannot see the change uses the preceding values. A new call uses the new values once its snapshot
   includes the publication (B13, N4).
6. Verify a new public HTTPS endpoint and a previously unseen API model can publish offers and execute through the same measured release without any Parameters write, membership request or relist. Only the canonical Book, valid W3/G10, actual funded capacity and valid numeric market snapshot are required. Buyer endpoint filtering is local (C1).

### 4.10 A seller orders a machine

The seller orders its machine on chain and gets the `DeployCert` or the failure on chain, so no order or answer
depends on a connection to the deployment module, and native results already established remain available. On restart unknown originals may remain pending under D3/D4.

```mermaid
sequenceDiagram
    participant W as Seller wallet
    participant O as Order contract miner.order
    participant D as Deployment module in its Nitro enclave
    participant MW as Deployment module's wallet
    participant N as Nitro verifier contract
    W->>O: order with the price
    Note over O: emits deploy.order with the order number
    Note over D: reads the deploy.order event from the Block Manager
    Note over D: orders the machine at the hosting provider, checks the miner, signs the answer
    D->>MW: signed send of the answer
    MW->>N: deploy_answer
    Note over N: checks the module's registration and signature, emits deploy.result
    N->>W: deploy.order.success or deploy.order.failure
    Note over D: after a failure answer, delete unused resources, then retry only after D3 reconciliation
    Note over W: keeps the machine of a success, emits tee.machine
```

1. The seller sends `order{provider, release_id}` with that provider's price through its seller wallet
   to the order contract of the module operator it chose (call 30, K1). The order contract numbers the order and emits `deploy.order` with the ordering wallet (R2).
2. The deployment module of that module operator follows the contract's `deploy.order` events from a Block Manager of the network (3.1), over TLS ending
   inside the enclave, so it trusts that Block Manager rather than the parent relay (D1). For each new order it runs
   the deployment of T §22 with its module operator's account at the hosting provider.
3. It signs the answer in its TEE with its module key (T §22.6) and sends it through its own standard wallet, whose
   key is the module key, to the Nitro verifier contract with `deploy_answer` (call 32, D2). The wallet adds the
   module's registration (W4); the module operator tops it up with `receive` (#19).
4. The Nitro verifier contract checks the sender, the module's registration and the
   signature, emits `deploy.result` and sends `deploy.order.success` or `deploy.order.failure` to the seller wallet
   that placed the order (call 33, V12). Once emitted, reconcile the original native message under G11/D3; this does not guarantee unseen old ingress or downstream acceptance.
5. The seller wallet accepts a checked answer only from the fixed Nitro verifier and joins the original paid order under W6. A paid order remains open until matching success; an interrupted order may remain pending indefinitely while the original W1 or downstream outcome is unknown. A reconciled failure follows D3/D4 and unused-resource cleanup in T §22.6. On success the seller client reads deploy.success for the exact operator/order/wallet and obtains the certified machine address.


The machine is paid for by the module operator's account at the hosting provider.

## 5. Rules

Rules are the exact behavior each contract and program must implement: what it accepts, what it
checks, what it changes, what it sends, and its error codes. The code of each contract and program
is written from them, the tests check them one by one, and a reader uses them to check what a
contract will do with a call. The scenarios of section 4 show the order of calls; the rules give the
exact checks behind each step.

**Native chain authority (owner decisions 2026-12-09 and 2026-12-12).** Use the existing AVM SDK and the finalized native account state, authenticated business events and native callbacks that a particular business decision actually needs. AVM is the authority for execution, ordering, atomicity, fees, balances, returns and replay protection. Read the required finalized fact, decide, submit, and wait for the required next finalized fact or definitive native rejection before a dependent action. Unrelated work continues. Do not infer success or failure from consumed, silence, timeout, missing events or HTTP status. Keep only the original business identity and actual business obligations; do not reconstruct transaction status, fees, refunds or native execution in a second application protocol. Use native internal-event reads and authenticated messages in contracts.

**Native reserves and finality (binding owner clarifications 2026-12-12 and 2026-12-14).** Existing SDK 0.7.2 interfaces suffice for the base backend. No generic durable receipt-by-hash, per-operation attribution of native fees/returns, atomic common account/event cut or route-price oracle is a DEX.DO requirement or release gate. Observe only the finalized business fact needed, through the existing state/event/callback mechanism; finality belongs to AVM. Fund wallets sufficiently with ordinary receive and use the approved fixed funding/fee amounts for real operations (G6). Do not calculate native fees to the smallest unit or replicate runtime routing, affordability, execution, storage, finality, retry or refund logic. Attach the documented sufficient receiver reserve. AVM selects the actual route and must preserve and settle the reserve under G6. Do not classify fee routes by DApp ID, incoming FUEL, or predicted topology. No invented contingency reserve, balance credit, new callback/acknowledgement protocol, or fee ledger. Preserve commercial amounts, custody, policy, authorized operation identities and the actual business checks. A separately demonstrated AVM defect can be reported to its owners, but no speculative interface request blocks the base backend.

Rule ids are stable across revisions; a rule cited elsewhere keeps its id.

### 5.1 Shared rules

Every contract and program applies these shared rules wherever it uses the value they define; they act in all scenarios of section 4.

- **G1.** Gives every request one unique `context`, so a certificate can only pay the request it was made for, at most once; the seller program and the stream contract use it (scenarios 4.4 and 4.8). A deal serves many requests, so the context is derived from the stream address and the request number `n`: `context = SHA-256("tee-market/v1/context" ‖ 0x00 ‖ stream address (64 bytes) ‖ u64be(n))`.
- **G2.** Proves that an inference request comes from the buyer who ordered the deal; the seller program checks it before it admits the request (scenarios 4.4 and 4.8). Request signature, the same for every request of the deal: `sig = Ed25519(buyer key, SHA-256("tee-market/v1/request" ‖ 0x00 ‖
  stream address))`; the buyer key is the one-time key whose public part (`buyer_pubkey`) is in the
  order. The seller program checks it, never a contract.
- **G3.** Fixes how much an inference request costs and the most it can cost, so the buyer can bring enough money and the seller is always covered; the buyer client, the book and the stream contract use it (scenarios 4.4 and 4.6). Amount: `floor(((input - cached) × p_input + cached × p_cached + output × p_output) /
  1,000,000)` in u128; prices are u64 SHELL base units per million tokens, `p_cached <= p_input`.
  The reserve is the most one inference request can cost at the seller's prices. With `L` a context length in
  tokens: without `max_tokens`, `reserve = ceil(L × max(p_input, p_output) / 1,000,000)`; with
  `max_tokens = m <= L`, `reserve = ceil((L × p_input + m × max(0, p_output - p_input)) / 1,000,000)`.
  Every request of a deal uses as `L` the `context_length` of the selected offer at the order, which the deal keeps
  in its terms (S1). A request's reserve uses the `max_tokens` of its body, if it sets one, and none if it also
  sets `max_completion_tokens` to a value other than null; the deal's worst-case
  reserve is the reserve without `max_tokens`. There is no price for cache writes: the three prices stay input, cached input and output, and
  cache writes count as input tokens at the input price, as the plugins already report them.
- **G4.** Fixes the format of the miner's signed certificate and of the deal result that the book reports; every contract that checks a certificate relies on it (scenarios 4.4 and 4.5). A certificate is TMU3 (123-byte preimage, 64-byte signature); a contract checks
  `Ed25519(miner_pubkey, SHA-256(preimage))`. A `closed` entry is `{status, code, input, cached, output,
  first_token_ms, generation_ms, amount}`.
- **G5.** Bounds every offer and deal in time, so no money stays locked for long; the book, the stream contract and the seller program apply it (scenarios 4.4, 4.7 and 4.8). Times, all data of the contracts that apply them, with the starting values of §6: an offer lives until its exact G10 signed expiry, no later than the current Book lifetime (20,000 s initially) from signing and registration/qualified authority cutoff (B1/B2). After the first `close` of a deal, its stream contract accepts invoices and refusals for the deal's closing time, 1,200 s (`ends_at`: 300 s for the seller program to see the closing event, the 600 s inference request limit of T §17, a 300 s delivery margin), and then a second `close`, or a suitable actual call to a new Stream under S5, ends the deal (S5). Anyone may close a deal the deal's `STREAM_IDLE`, 3,600 s, after its last funding, invoice or refusal; each of them restarts this time (S5, S7). A deal's closing time and `STREAM_IDLE` are the book's values when the deal was created (B5, S1).
- **G6.** Fund the required native effects under the selected AVM profile using SeHor's approved fixed operation funding, tariffs and measured receiver reserves. The sender supplies a sufficient reserve for every outbound that may be paid, including a same-DApp outbound after a possible future split. AVM alone selects whether the actual route is free or paid, independently of whether a receiver reserve was supplied. Do not classify a route using DApp identity, incoming FUEL or a projected split, recompute actual delivery charges, or duplicate the VM's balance/fee checks. Use actual native balance and required commercial custody to choose business amounts, with the fixed applicable outgoing funding; do not build a native fee or refund ledger. GOSH funds its shared accounts (K2), sellers fund their Books (P7), each wallet owner funds the wallet, and deal money/commission cover their specified obligations. Anyone can top up by ordinary receive. It is permitted to fund an operating or test wallet sufficiently in advance; no exact-cost wallet prefunding or per-operation fee attribution is required. Native execution/storage charges remain AVM's responsibility. G11 specifies when to request a native callback. Fixed transparent tariffs for real operations need not equal actual native gas; count them once, never as a refundable deposit or a second charge. Preserve the actual payer, recipient and commercial amount; do not use someone else's protected principal as general fee funding. No independent contingency reserve. S8.4 narrowly specifies parameterized seller-funded native storage for a dedicated daughter ordering wallet and a CLOSED Sandbox Order needing release; it is not a commercial tariff or general reserve.

  AVM must preserve and back any explicitly supplied receiver reserve exactly once at commit, even if the route is local at that point. A split after commit must leave a valid and sufficiently funded message deliverable, including a valid K1 deploy. See Vote §§3–4 for the custody operations that rely on this guarantee. Owner decision on reserve preservation (AVM design record 3663, comment 7705319401).

  On successful free execution, AVM must credit the entire reserve once to the receiver as ordinary SHELL. On successful paid execution, AVM must deduct only the actual native charges applicable to the reserve and credit the entire remainder the same way. Any amount credited to the receiver is excluded from a callback refund to the sender. Native failures, refusals and failed deploys follow their existing native charge and return rules. Owner decision on successful execution (AVM design record 3664, comment 7705320557).

  **Known runtime gap.** The pinned SDK 0.7.2 runtime (`8fd9a745`) and the inspected node revision (`1c1476d`) zero the receiver reserve during local materialization. A split can then cause rejection on a later paid route despite sufficient funding at commit. G11 describes the pinned runtime's success callback behavior.

  Fixed native funding for Boosts and mining uses `MINING_FUEL` = 100,000 SHELL base units (0.0001 SHELL) as the receiver reserve and `MINING_ROUTE` = 100,001 base units (0.000100001 SHELL) for the paid route, including the one-base-unit delivery fee. `BOOSTS_ROUTE` equals `MINING_ROUTE`. Use these amounts for the specified Boosts deployment, Wallet/Boosts calls, mining proposal deploys, votes, notices, reclaims, population and decision requests, withdrawals, idle requests and replies, and Book eligibility requests and pages. Original native callbacks use the prepaid `CALLBACK_FEE` of one SHELL base unit on this profile under G11. The native route funding is separate from the operation's attached value and fixed tariffs.

  Fixed tariffs (G6). Include each applicable tariff once in the published attachment for the operation or actual answer. Where a fixed attachment already includes the tariff, do not add it again. A tap_reward call carries one 0.01 SHELL attachment, which also funds the reply when the call emits one. The ROOT_FEE and ROOT_REPLY names do not add a second tariff to that attachment. Keep each tariff identifiable apart from the operation’s commercial principal and native funding. 1 SHELL = 10^9 base units.

  | Tariff | Amount | Kept by | Charged on |
  |---|---|---|---|
  | `BOOK_FEE` | 10,000,000 (0.01 SHELL) | Book | `market.sell`, `market.withdraw`, `market.order`, `market.next`, `market.reclaim`, `book.eligibility_sync` |
  | `CALL_FEE` | 10,000,000 (0.01 SHELL) | each verifier contract | `tee.challenge`, `tee.verify`, `tee.deploy_answer`, `tee.prepare_collateral` (V4 specifies the fixed standard attachment and the cache-hit minimum) |
  | `ROOT_FEE` | 10,000,000 (0.01 SHELL) | mining root | `get_tap`, `level_transition`, `tap_reward`, `mining_root.vote_population`, `mining_root.vote_decided` |
  | `ROOT_REPLY` | 10,000,000 (0.01 SHELL) per answer | mining root | each reply to `tap_reward`, `idle` or `mining_root.vote_population`, and each page of `eligibility_list` |
  | `ROOT_REPLY` | 10,000,000 (0.01 SHELL) per answer | mining proposal contract | each reply to `mining_vote.vote` or `mining_vote.reclaim` |
  | `PROPOSAL_CREATION_FEE` | 1,000,000,000,000 (1,000 SHELL), nonrefundable | mining root (500 SHELL before outgoing costs) and mining proposal contract (500 SHELL with its deploy) | `mining_root.propose`, once per created proposal |

  Opening commits the initiator's recognized NACKL from their canonical Boosts as the child's first ballot. Boosts supplies fixed `BOOSTS_ROUTE` funding and the prepaid native failure callback for its Root request, in addition to the creation fee. Root funds native deploy delivery and any surplus payment from its 500 SHELL share. The other 500 SHELL accompanies the deploy for native Init, execution and storage. Only excess SHELL returns to the canonical Wallet. Native code publication is funded separately.

  The caller of `mining_vote.finalize` attaches `VOTE_FINALIZE_FUNDING` = `2 * ROOT_FEE + ROOT_REPLY + 2 * MINING_ROUTE` (30,200,002 SHELL base units). The original population request attaches `ROOT_FEE + ROOT_REPLY`, funds one `MINING_ROUTE` and requests a prepaid native callback carrying the population answer. The child keeps `ROOT_FEE + MINING_ROUTE` for dispatching its decision. Its operating funds pay the native callback fees for the request and decision. A definitive native refusal of the result permits an explicit dispatch of the same stored result using actual returned or operating funds. A result that has never been sent can also be explicitly dispatched from those funds. Both paths reuse the original population and finalization attachment (Vote §3). Boosts supplies `BOOSTS_ROUTE`, `ROOT_REPLY` for the child's answer and the original native callback fee for each outbound vote or reclaim.

  The standard `tee.prepare_collateral` client attaches fixed `VERIFIER_PREPARE_VALUE` = 100 SHELL (100,000,000,000 base units) as the total attached value, including `CALL_FEE` once. V4 specifies the `CALL_FEE`-only minimum for an authenticated active cache hit and accounts for native storage separately.
- **G7.** Says when a seller is paid after the buyer moves to another offer, so neither side loses money unfairly; the buyer client, the seller program and the stream contract apply it (scenarios 4.6 and 4.7). The switch rule. A move to another offer happens only before the first token, on the errors of C4. The buyer client
  orders a deal from the new offer (C4) and closes the old deal, and the move counts as a buyer disconnection (O §8.1, item 5): a seller
  that still certifies its result for the request it admitted is paid for the usage its provider reported, because
  the old deal accepts invoices for its closing time after its first `close` (G5, S5). An attempt that ended with a refusal,
  a silent seller or a certificate after the closing time is not paid. After the first token there is never a
  move.
- **G8.** Buyer funds order/next through the Book. For each admitted request the business amount at risk is the G3 maximum token payment and its commission, frozen in S1; commission on paid tokens is ceil(pay × commission_bp / 10000), capped by S3. Use only explicit G6 native execution/storage funding; epoch work is charged only for its actual native effect, not on every request. Free money is the authenticated native usable balance less actual third-party business amounts and distinct admitted but not yet settled work not already debited. Use the fixed G6 funding for actual proposed operations; native fees are not recalculated per request. The deal funds one `ROUTE` for the required `market.closed` on each invoice before allocating the seller payment and commission. Keep the final-close funding available. At each finalized read use the actual balance; no synthetic per-request rent, repeated funding charge, forecast debit ledger or extra cushion. Buyer and seller use the same calculation in background reads; no chain read in the token path. Fund the actual Init, current stored state and required outgoing effects under G6, including the approved fixed operation attachments where applicable. Business idle/closing durations and conditional availability are not authority for independent fixed final-close or active-rent reserves. Keep the original seller-funded slot backing under B1/B5/S1/S9 as actual commercial custody, return unused backing under S9, or protect buyer principal first on no handover under S5. Insufficient actual funding refuses the unaffordable transition under AVM; the owner may fund by ordinary receive. No fixed additional storage window is funded after the deal's idle and closing times; any later native rent is paid from its actual balance or explicitly supplied funding. No hypothetical future failure justifies extra principal, reserve or settlement protocol. Transparent owner-approved fixed tariffs and funding amounts for real operations are permitted and need not equal exact per-operation gas. Keep these disclosed amounts distinct from commercial principal and native charges; do not charge for a nonexistent effect, charge twice, or add a fee-credit ledger.
- **G9.** Lets a contract trust a seller's registration without reading another contract; the book and the stream contract apply it when an offer or an invoice arrives (scenarios 4.3 and 4.4). Standard wallet address. `wallet_address(key)` is the K1 address of the wallet with that
  key. The book checks that the sender of `sell` equals
  `wallet_address(wallet_pubkey)` for the key in the message and puts that sender as `seller_wallet` into the terms of each
  deal (B1, S1); the stream contract checks that the sender of `invoice` is that `seller_wallet`. The wallet's authenticated code then
  guarantees that the attached registration is the one it holds (W3, W4). The same check proves a message from a
  book or a shared contract: the AVM gives the receiving contract the sender's address (`Caller::Internal(source)`, AVM SDK
  `crates/avm-contract-sdk/src/input.rs:34-37`, `411-417`), and a deployment address is derived from the package,
  owner, salt and init data (AVM SDK `docs/getting-started.md:62-64`), so a message from the K1 address of a book or
  a shared contract can be sent only by that contract's code, fixed or, for the K4 contracts, a version of its package that the GOSH multisig moved it to (K4). A contract
  accepts a message from one of them only when the sender equals that contract's K1 address (W3, W6). The DApp of a
  book holds only the book and its stream contracts: only a contract of a DApp deploys into it (K1), the book deploys
  nothing but its stream contracts (B5), and a stream contract deploys nothing. So there the sender's DApp is the proof:
  the book is the contract that created the stream contract's DApp, and the sender of `closed` or `ended` in the book's
  own DApp is one of its stream contracts, the one of the deal at the sender's address.
- **G10.** Makes every offer the TEE's own statement, so a seller cannot publish through its wallet prices, a
  provider or a context length that its seller program did not send; the miner signs it (T §10.10), the
  book checks it (B1) and the buyer client may check it again from `tee.offer.stored` (C1) (scenario 4.3). Offer
  signature: `offer_sig = Ed25519(miner key, SHA-256(preimage))`.
    Endpoint-market ordinary preimage = ASCII("tee-market/v3/offer") ‖ 0x00 ‖ book address[64] ‖ wallet_pubkey[32] ‖ u64be(p_input) ‖ u64be(p_cached) ‖ u64be(p_output) ‖ u8(len) ‖ canonical provider endpoint ASCII (T §4, 1..255 bytes) ‖ u32be(context_length) ‖ u32be(add_slots) ‖ u128be(slot_backing) ‖ u64be(expires_at) ‖ u64be(boost_previous_signed_at) ‖ u64be(boost_through) ‖ u64be(signed_at). Strict registered miner signature over SHA-256(preimage). Before signing the measured core verifies exact endpoint, actual successful TLS/qualified model and the canonical K1 Book for that model through the existing measured seller boundary; the seller reserves P8 capacity. The signature commits the readable URL, not a seller-chosen ID, certificate blob or separate host label. The Book validates its canonical syntax and derives provider id = SHA-256(exact URL ASCII bytes), stores the exact URL and compares the full URL on any digest match; never accept a conflicting opening. TLS certificate renewal does not change endpoint identity. X6 uses v3/tee-offer and its existing evidence suffix; a normal TLS endpoint is not a TEE claim. Both Boost fields zero means no completed interval; otherwise B §2. Historical v1/v2 slug signatures and package layouts are readable only as historical originals; use a distinct compatible package/vector before first release, never reinterpret old state or allow old signatures to authorize new slots.
- **G11.** Native callback outcome identifies the exact original effect, not merely a method or amount. A refusal returns native status §3.2; its callback has an empty body, authenticated source, original handler and cause_msg_hash assigned by the VM after emission. Under W1, the wallet requests the existing native callback for `miner.order.order` or `boosts.buy`, or when the original signed `fuel` is nonzero. Evaluate the signed `fuel` before applying any W1 reserve override. Use the original nonzero ingress nonce as handler (#44). Ordinary payments require no generic result callback or application receipt. Boosts accrued rent accompanies an actual Wallet-to-Boosts business or counts message under W7/B §5; there is no separate rent-only receive. A native refusal leaves actual rent already collected paid and returns the remaining value under native rules; it does not rewind the committed wallet rent clock. The runtime authenticates that original handler/source. When an authenticated refusal callback executes, emit tee.call.failed{to,nonce,status} (172 aggregate bytes: 64 topic + 15 name + 13 field names + 80 values); readers obtain original method/business identity from the exact signed W1 execution. Do not retain a separate method-only callback ledger. Success of a business transition is established by the relevant finalized native state/event or required native callback, not absence of failure. No universal receipt-by-hash is required. Historical method-only events remain readable but cannot prove an ambiguous individual effect.
   The pinned runtime may return unused receiver reserve to the sender through a success callback. B5's forwarding rule applies to the actual return in that callback. The approved native rule in G6 credits the unused reserve directly to the receiver.

   Use the actual required native callback charge and validated receiver reserve of the selected SDK/runtime for operations that require an outcome, including deploys and necessary old-interface compatibility. Authenticate the original recipient, handler and native cause; do not infer an outcome from an amount or arrival order. Ordinary native receive payments add no application payment receipt, confirmation handshake, debt ledger or retry protocol.

- **G12.** Fixes the bytes of every call, so that all contracts and programs agree on them; every contract applies it to
  every call. The body of a call is one ABI `bytes` value: its length (u32) and its bytes; only `deploy_answer` has 72
  bytes before it (V10). A body of another form is `malformed`. So no body begins with `ACDP`, the mark of a deploy
  (AVM `avm-contracts.md`), whatever address or number it carries. The calls of V10, N5, R5 and S9, `receive` and `lock_code`
  hold a JSON object, the last two an empty one; the calls below hold their fields in this order, without names, separators or
  padding. Integers are little-endian; an address is its 64 bytes `dapp_id ‖ account_id`; keys, hashes, signatures and
   certificates are their bytes; a value marked * has its byte length (u32) before it. In endpoint-market sell and reclaim `provider` is the canonical HTTPS URL ASCII of T §4 (1..255 bytes); in withdraw/order it is exactly 32 raw digest bytes (length prefix exactly 32). S1 stores the full URL using u8 length. In compact offer/deploy events the provider reference is the derived raw digest, not a URL; obtain exact URL from authenticated original sell/S1. All widths, URL canonical syntax, exact trailing bytes and digest equality are checked. Host/deployment provider fields are unchanged.


  | Call | Method | Fields |
  |---|---|---|
  | `add` (#1) | `code_store.add` | `snapshot_hash`, `module_release_id`, the module's `measurements`*, the number of miner releases (u32) and for each its `platform` (u8), `release_id` and `measurements`*, then `csp_ids`* (the JSON list), then `adapter_digests`* (the module's measured adapter digests, each the 32-byte SHA-256 of the exact adapter artifact bytes, unique and byte-sorted) |
  | `retire` (#38) | `code_store.retire` | `release_id`, `retire_at` (u64) |
  | `sell` (#9) | `market.sell` | `wallet_pubkey`, `registration`, the three prices (u64 each), `provider`* (exact endpoint), `context_length` (u32), `add_slots` (u32), `slot_backing` (u128), `expires_at`, `boost_previous_signed_at`, `boost_through`, `signed_at` (u64 each), `offer_sig` |
  | `withdraw` (#10) | `market.withdraw` | `provider`* (Data32 endpoint digest) |
  | `order` (#11) | `market.order` | `seller_wallet`, `provider`* (Data32 endpoint digest), `buyer_pubkey`, `buyer_box_pubkey`, the three prices (u64 each), `context_length` (u32) |
  | `invoice` (#13) | `stream.invoice` | `registration`, `n` (u64), `cert` |
  | `refusal` (#14) | `stream.refusal` | `n` (u64), `cert` |
  | `closed` (#15) | `market.closed` | `n` (u64), `entry`, `seller_wallet`, the deal's three prices (u64 each, S1), `provider_id` (32-byte SHA-256 digest of the S1 seller endpoint, omitted in legacy reports per Vote §5) |
  | `paid` (#16) | `wallet.paid` | `model_hash`, `totals` |
  | `close` (#17) | `stream.close` | `reason` (u8) |
  | `send` (#18) | `wallet.send` | `to`, `method` (u64, the method id), the number of currencies in `value` (u32) and for each its id (u32) and amount (u128), `fuel` (u128), `body`* |
  | `next` (#20) | `market.next` | `stream` |
  | `fund` (#21) | `stream.fund` | `payer` |
  | `ended` (#22) | `market.ended` | `handover` (u8, 0 or 1), `seller_wallet` |
  | `reclaim` (#42) | `market.reclaim` | `counter` (u64), `model_hash`, `buyer_wallet`, `buyer_pubkey`, `buyer_box_pubkey`, `seller_wallet`, `miner_pubkey`, `tls_spki_sha256`, the three prices (u64 each), `context_length` (u32), `provider`* (exact endpoint), `closing_s`, `stream_idle_s`, `commission_bp` (u32 each), `deal_money` (u128), `handover_backing` (u128) |
  | `boosts.paid` (#43) | `boosts.paid` | `stream`, `model_hash`, `wallet_key`, `totals` |

  `registration` is `miner_pubkey`, `tls_spki_sha256`, `platform` (u8: 1 TDX, 2 SNP, as in `add`), `release_id`,
  `issued_at` and `expires_at` (u64 each), 113 bytes; `entry` is `status` (u8), `code` (u16), `input`, `cached`,
  `output` (u64 each), `first_token_ms`, `generation_ms` (u32 each) and `amount` (u128), 51 bytes; `totals` is `epoch` (u32), `input`,
  `cached`, `output` (u64 each), `amount`, `commission` (u128 each), `paid_n` and `refused_n` (u32 each), 68 bytes; `cert` is the
  preimage and the signature of T §12.3, 187 bytes. A method id is the one that the AVM SDK builder derives from the
  method's name.

### 5.2 GOSH multisig and contract identities

The GOSH multisig and the contract with the deployer and miner code implement these rules, and every contract and client uses K1 to compute addresses; they act when the market is set up and in scenario 4.1.

- **What it is:** The contract with the deployer and miner code is the list of admitted releases of the deployment module and the miner, with their measurements.
- **Why it exists:** It is the one place where GOSH admits a release, so every verifier contract accepts exactly the admitted code.
- **Who deploys it, and when:** The GOSH multisig, once, by an internal message into the GOSH DApp, before any other market contract (K1, K2).
- **Who calls it:** The GOSH multisig: `add` (#1) records a new release, `retire` (#38) sets a miner release's `retire_at` and `lock_code` (#41) locks its code; anyone: `receive` (#19) tops up its balance.
- **What it stores:** Each admitted release with its code hash and measurements: `snapshot_hash`, `module_release_id`, `miner_releases`, `csp_ids`; and `code_locked` (K4).
- **What it sends:** `admit` (#2) to the verifier contract of each release's platform and to the GOSH multisig's order
  contract for each miner release, and `retire` (#40) to the same two contracts (K3).
- **Which events it emits:** `tee.release.added`, `tee.release.admitted`, `tee.release.retiring` and `tee.code.locked`.
- **In which scenarios it acts:** 4.1.

Rules:

- **K1.** Makes every contract address computable by anyone, so clients find the right contracts and a fake one cannot pose as them; every contract and client relies on it, in all scenarios. Identities. The account id of every contract is that of the AVM
  (AVM `addressing-and-account-state.md`), with an empty `ui_name`: `BLAKE3("AVM_ACCOUNT_ID" ‖ u16le(0) ‖ package id ‖
  owner_id ‖ u16le(length of salt) ‖ salt ‖ BLAKE3(init data))`. A contract compares whole addresses, because the DApp is not in
  the formula. The inputs:

  | Contract | DApp | `owner_id` | `salt` | Init data |
  |---|---|---|---|---|
  | contract with the deployer and miner code | GOSH DApp | GOSH DApp id | `"code_store"` | package ids |
  | SNP, TDX and Nitro verifier contract | GOSH DApp | GOSH DApp id | `"tee.verifier.snp"`, `"tee.verifier.tdx"`, `"tee.verifier.nitro"` | package ids |
  | mining root contract, parameters contract | GOSH DApp | GOSH DApp id | `"mining_root"`, `"parameters"` | package ids |
  | mining proposal contract | GOSH DApp | the mining root's account id | the proposal ID (u64 little-endian) | market package IDs, Root account ID (32 bytes), G12 endpoint bytes, action (u8), closing chain time (u32 little-endian), and the initial ballot option (native request ID u64, Wallet key 32 bytes, choice u8 and committed amount u128 in base units; Vote §3) |
  | mamaboard catalog contract | GOSH DApp | GOSH DApp id | `"mamaboard_catalog"` | package ids |
  | order contract of a module operator | GOSH DApp | the module operator's account id | `"miner.order"` | package ids |
  | spot order book | the book's DApp (its own address) | GOSH DApp id | `"market.book" ‖ model_hash ‖ u64be(flags)` | package ids |
  | stream contract | the DApp of its book | the book's account id | the book's order counter (u64 little-endian) | its terms (S1) |
  | wallet | the user's DApp (its own address) | GOSH DApp id | its key | package ids |
  | Boosts contract of a wallet | the wallet's DApp | the wallet's account id | `"market.boosts"` | the address of the mining root contract followed by the address of the mamaboard catalog contract (128 bytes, each `dapp_id ‖ account_id`) |

  A Book is unique per (model, flags=0): model_hash = SHA-256(exact provider API model name ASCII, T §4); "market.book" is the existing salt prefix. Anyone may deploy the canonical measured-compatible Book for a valid model name. No Parameters model listing.


  Who deploys what. Each DApp's id is the `account_id` of the contract whose external deploy created it:

  | Who | Deploys | Message | Into DApp |
  |---|---|---|---|
  | GOSH, with its key | the GOSH multisig | external | a new DApp, the GOSH DApp, whose id is the multisig's address |
  | the GOSH multisig | the contract with the deployer and miner code, the three verifier contracts (SNP, TDX, Nitro), the mining root contract, the parameters contract, the mamaboard catalog contract, the order contract of each module operator, which admits that operator | internal | the GOSH DApp |
  | a user (buyer or seller), with the user's key | the user's wallet | external | a new DApp of the user, whose id is the wallet's address |
  | a module operator relaying the module Wallet key's signed deploy | the wallet of its deployment module, after each module start (D2) | external | a new DApp of the wallet, whose id is the wallet's address |
  | the seller program, with the seller's key, when no book exists for the model and flags | the book | external | a new DApp of the book, whose id is the book's address |
  | a book | the stream contract of each deal | internal | the book's DApp |
  | a wallet, from its `init` under W1 | its Boosts contract | internal | the wallet's DApp |
  | the mining root | the contract of each mining eligibility proposal | internal | the GOSH DApp |

  Wallet Init requires a native external signature from the key in the Wallet salt. That signer chooses whether the
  canonical Boosts starts ordinary operation or awaits one migration. The native deploy method carries the choice.
  Both choices use the same Wallet and Boosts address preimages. See [TVM Boost and PopitGame migration](TEE_Boosts_Migration.md).

  The package ids of the table are the 32-byte ids of the packages `book`, `boosts`, `code_store`, `miner_order`,
  `mining_root`, `parameters`, `tee_verifier_nitro`, `tee_verifier_snp`, `tee_verifier_tdx`, `wallet` and
  `mamaboard_catalog`, in this order, one after another: 352 bytes, the same in every contract whose init data they are.
  The `mamaboard_catalog` id is not zero. A contract deployed before the catalog existed keeps its 320-byte init data
  of the first ten ids and reads it back from its state. New deployments use the 352 bytes by default. The order contract also
  accepts the legacy 320-byte form at its `init`. For an explicit `RootStart` (Vote §2), the mining root
  uses the 352 package-ID bytes followed by `REWD` and the 68-byte `RootStart`. In that configuration, all other rows whose Init data is
  “package ids” use those original 352 bytes followed by `ROOT` and the resulting 32-byte mining root account ID. The GOSH DApp id is the own `dapp_id` of a contract of the GOSH DApp and the
  `owner_id` of a book and of a wallet. From these values and a key, a model and flags or a module operator's account id
  a contract computes every address it needs; the AVM gives it its own address, `owner_id`, `salt` and deployer at
  `init`, so the init data repeats none of them. Only its book computes the address of a stream contract (B5).
  The seller image and buyer client use the fixed GOSH DApp id, package ids and, for an explicit RootStart,
  the resulting mining root account ID. They derive the other addresses from these inputs and the applicable key,
  model name, flags or module operator account id.
  The GOSH multisig's address is `{dapp_id = owner_id, account_id = owner_id}`, where `owner_id` is its account id; a
  rule that accepts a call only from the GOSH multisig compares the sender's whole address with it. A module operator's
  address has the same form, because W3 accepts no other `owner_contract` of a module, and a rule that accepts a call
  only from the module operator compares the sender's whole address in the same way.
- **K2.** Publishes the market's code once and funds the shared contracts at the start; the GOSH multisig applies it when the market is set up, before scenario 4.1. Publication and start balances. Only an external deploy carries code, and
  that publishes it; the AVM has no separate publish step. GOSH, with its key, first publishes the code of every
  market contract by an external deploy of one unused copy each, each in its own new DApp; every later deploy names
  the published code. The code is the same on the test and the production network: no code holds a network id, an address
  or a package id. The book's code holds the code hash and the descriptor hash of the stream contract's code, and the
  wallet's code those of the Boosts contract's code, from which the package id and the code selection of the deploy follow,
  so publish the initial Stream and Boosts package identities and code selections first. Stream code remains immutable; a Boosts upgrade preserves its original package identity. Then GOSH, with its key, once and before any other deploy,
  funds the address of the GOSH multisig and deploys the multisig there by an external message, which creates the
  GOSH DApp (K1). The multisig then deploys, by internal messages into the GOSH DApp, the contract with the deployer
  and miner code, the three verifier contracts, the mining root contract, the parameters contract and its own order contract,
  each at its K1 address, funded from its own balance for the actual native Init and required storage/execution under G6; it deploys the order
  contract of another module operator the same way when GOSH admits that operator. Publish the initial numeric market/tuning values under N4.
  Publish the immutable mining proposal code as a `no_owner_package` before the mining root uses it. The root pins the proposal WASM and descriptor hashes, which determine the separate package ID and selected code ID. The eleven shared package IDs keep their existing order and length. The root deploys each proposal using its K1 inputs. The proposal checks the full canonical mining root address as its Init caller and checks its own canonical address.
  The unused copies of the stream contract and of the Boosts contract keep nothing and refuse every call (S1).
  GOSH and its multisig pay these deploys. The seller program that deploys a book pays its native deploy and required storage/execution (K1, P7, G6). The three verifier contracts, the contract with the deployer and miner code,
  `miner.order`, mining root, wallet, Boosts and Book use owner-controlled packages, not `no_owner_package`, so the package owner can publish new versions (code selections) in the same package. On mainnet the package owner key is held separately from GOSH multisig custodians; publication authority alone does not authorize a deployed-account upgrade. A new version changes no
  address and no deployed contract: a contract moves to it only by its own `CODE_UPGRADE` (K4). Their first deployed
  code already handles `CODE_UPGRADE`, because code without the handler is immutable (AVM `code-upgrade.md`).
  The remaining fixed packages, including Stream, retain `no_owner_package` and no upgrade handler. A separate historical minter artifact is not required by the direct root-mint design. The provider-keyed Book and provider-bearing Stream layouts start a fresh market with no migration of earlier test state. The stream checks its canonical deployer (S1), and Book takes numeric `market` only from Parameters (B13).
- **K3.** Admits a new release so that the verifier contracts accept its machines; the contract with the deployer and miner code applies it when the GOSH multisig adds a release (scenario 4.1). `add{snapshot_hash, module_release_id, miner_releases, csp_ids, adapter_digests}` (#1): only from the GOSH
  multisig (an empty `add` also from the contract itself, below), else `unauthorized`. It stores the entry, with `adapter_digests` bound to its module release, and emits `tee.release.added`. It then admits the entry's releases in publication order, the module release first. For each release it emits `tee.release.admitted` and sends `admit{release_id, measurements, csp_ids, module}` (#2) to the verifier contract of the release's platform (the module release to the Nitro verifier contract, with `module = true`; every miner release has `module = false`), and `admit{release_id}` (#2) for each miner release to the GOSH multisig's order contract (R6). One call admits at most 200 releases with at most 655,360 bytes of these messages, because the AVM bounds the events, the messages and their bytes of one execution (AVM config `max_events_per_output`, `max_outbound_messages`, `max_outbound_bytes`). While releases remain, the contract sends itself `add` (#1) with an empty body. That call continues the admissions where they stopped and adds no entry. The GOSH multisig may also send it. The
  source stays in the GOSH L1 repository; the entry binds its hash
   (T §22). Inference endpoints/models are authenticated owner grants and actual measured discovery (T §4), not Parameters membership or the measured image's test catalogue. Hosting provider console plugins are distinct (O §6.4); changing genuinely different executable hosting protocol follows K3 release process.
  GOSH admits only miner releases that the current serving module image can deploy at every hosting
  provider its order contract lists, so a paid order has a deployable image and compatible plugin (R1, R2).
   retire{release_id,retire_at} (#38) only from GOSH multisig; admitted release required. First retirement may be immediate; existing cutoff may be edited only while receiver block_time is strictly before it; once effective refuse overwrite malformed. Emit tee.release.retiring{release_id:Data32,retire_at:U64} and send identical cutoff to V2 and R6. No revival; current policy consumers require that exact authenticated event/input.
  An `add` or a `retire` that finds no room in the state for what it
  stores is refused with `full`. Codes (§3.2): `unauthorized`, `malformed`, `full`.

- **K4.** Keeps fixes and security-policy changes at stable K1 addresses, until GOSH locks the code of a contract. For the three verifier contracts,
  the contract with the deployer and miner code, `miner.order` and the mining root contract, the package owner key, held by GOSH, publishes a
  new version of the code, a code selection in the same package; the GOSH multisig then sends `CODE_UPGRADE` to each affected account.
  Publication alone changes no deployed account. The current contract code authorizes the upgrade only when the
  sender is the GOSH multisig (K1) and `code_locked` is not set, else `unauthorized`. Moving
  this authority to another account is itself an upgrade whose code accepts that account. The old code returns
  exactly one `CodeUpgradeIntent` naming the target selection and expected code hash. The VM checks the same package
  and commits the code switch and any validated state migration atomically; a failed upgrade changes neither application data nor selected_code_id and commits no unauthorized application effect. Actual native failure fees and storage rent may change the account balance, rent metadata and full account_hash; a genuine pre-execution refusal with no native account update preserves the entire image. Apply the existing AVM account-state and fee rules. Upgrades do not
  shorten issued registration expiry.
  `lock_code{}` (#41) only from the GOSH multisig, else `unauthorized`, ends this for the contract that receives it: it sets
  `code_locked`, which `init` leaves unset, and emits `tee.code.locked{selected_code_id}` with the code that stays. Nothing
  clears it, and a repeated call changes nothing. From then on that contract takes no fix and no policy change, so GOSH
  locks the three verifier contracts together. Every version keeps this rule; one that does not can only come in before the lock.
  **Wallet, Boosts and Book selection (owner 2026-12-05).** A Wallet accepts the existing reserved native `avm.code_upgrade` external message signed by its own owner key with AVM's native ingress and replay rules under W1. Boosts accepts that native message only from its own K1 wallet through ordinary owner-signed send. Parameters accepts `set_book_code{selected_code_id,code_hash}` only from GOSH multisig and emits `tee.params.book_code` (N4). Each Book observes the latest authenticated native Book-code event on its existing declared Parameters reads; when its selection differs, it sends itself the existing `CODE_UPGRADE` with the approved selection/hash. Accept only the Book's own internal sender and the exact latest approved selection in the native execution snapshot; native VM same-package and state-transition checks apply. No direct administrator upgrade of individual Books, additional approval step, registry or scheduler. A rollback is publication of the previous approved selection using the same event, subject to valid state compatibility. Preserve original offers, balances and actual outstanding business obligations across valid upgrades. Stream has no upgrade handler. Do not retain obsolete ordinary-payment receipt/debt state.
  A security-policy change is a verifier contract upgrade whose new code carries the changed rule, its `scope`, its
  `effective_at` (chain time, chosen by GOSH from the vulnerability's severity and whether a fix is available now, so users can relocate before it)
  and `critical` (whether the change is critical, T §20.2) as constants, and applies the previous rule before
  `effective_at`. `scope` is one ASCII string `<platform>:<product>:<hosting>`: `platform` is
  `snp`, `tdx` or `nitro`; `product` is, for `snp`, the CPU product named by the VCEK or VLEK certificate as the
  verification core reads it (`Milan`, `Genoa` or `Turin`), for `tdx` the FMSPC of the PCK certificate as 12
  lowercase hex digits, or `*`, and always `*` for `nitro`; `hosting` is a hosting provider id as the `miner.order`
   hosting list names it (R1), or "*". For each compatible verifier selection publish the exact selected WASM bytes via existing Code Library / approved source artifact. Keep the policy record exactly once in ordinary admitted static WASM data used by the verifier (not a custom section; AVM rejects custom sections). Locate it in the admitted data segments by the bytes ASCII("tee.policy.v1") || NUL || u32le(json_len) || json; json is compact UTF-8 canonical JSON {"scope":<ASCII>,"effective_at":<u64 decimal string>,"critical":<bool>,"previous":<V4 canonical policy JSON object>,"current":<V4 canonical policy JSON object>}. Sort object keys recursively by byte order, no whitespace/duplicate keys, exact integer/string encoding as V4 policy canonical JSON. The build uses these same record bytes/constants for actual verification; qualification independently rebuilds the admitted executable, opens its unique complete bounded record, compares actual code hash and applied policy, and rejects absent, ambiguous, malformed or unused policy data. Readers obtain the exact admitted WASM from the original authenticated native code-bearing publication using the existing Block Manager/native input reader when it actually exposes those bytes (a selection input alone may contain no blob). Otherwise the measured reader obtains the exact public executable from the already-approved release/build artifact, available before owner binding. The existing T §9.4 tool_data seller/policy path is only an optional resend to an already-bound miner with a registered seller tool. In either case verify BLAKE3 of exact admitted WASM against the actual successful selection before opening the tee.policy.v1 static-data record. The input is an untrusted public opening, not policy authority. No contract Code Library read or new network service. Missing opening withholds affected admission; use bounded artifact handling T §15. The current code emits tee.code.selected{selected_code_id,code_hash} in the same execution as authorized CodeUpgradeIntent, valid only if actual VM switch succeeds. Consumers verify exact selected code identity/hash, actual successful native selection and that opening, not a timestamp or a separate policy_announce transaction. Historical selections keep original notice and independently authenticated code baseline; missing opening/current selection refuses affected operation. For a GOSH Sandbox daughter and its appraisal by the Customer SDK and the parent this is fail-closed: an unopenable current selection refuses affected new sensitive operations and leaves the existing cutoff C unchanged (GOSH Sandbox Security Protocol S3). Preserve advance notice, previous rule before effective_at and no later selection advancing announced deadline; effective critical cutoff follows actual selected policy and P17. Apply each affected verifier, all three for critical Nitro; nitro_epoch latest effective critical Nitro change or zero. V4 raw/cache policy hash changes at effective_at. No new governance transaction or policy service.

### 5.3 Verifier contracts (SNP / TDX / Nitro)

The three verifier contracts implement these rules; they act in scenarios 4.1 and 4.2, and never in a deal.

- **What it is:** A contract that checks a miner's TEE attestation report; there is one per platform.
- **Why it exists:** It proves on chain that a machine runs admitted code before its seller may trade; only registration and renewal pass through it, deals never do.
- **Who deploys it, and when:** The GOSH multisig, once, by an internal message into the GOSH DApp, when the market is set up (K1, K2).
- **Who calls it:** The GOSH multisig: `set_times` (#26) changes its lifetimes, `CODE_UPGRADE` selects a policy and its opening and `lock_code` (#41) locks its code; the contract with the deployer and miner code: `admit` (#2) adds a release and `retire` (#40) sets its `retire_at`; a wallet: `challenge` (#3) asks for a one-time number and `verify` (#5) submits a report; any account, by an internal message: `prepare_collateral` (#4, SNP and TDX) checks platform certificates once; a deployment module's wallet: `deploy_answer` (#32, Nitro only) answers an order; anyone: `receive` (#19). Each `challenge`, `verify`, `prepare_collateral` and `deploy_answer` pays `CALL_FEE` = 0.01 SHELL once. The standard prepare attachment includes that tariff (G6/V4). A call below the applicable contract minimum is refused with `not_covered` (1007) and commits no caller operation. Native storage, charges and freezing are governed by the selected AVM profile.
- **What it stores:** The admitted releases, one open challenge per caller, a counter, checked platform certificates and its lifetimes: `admitted`, `challenges`, `counter`, the collateral cache, `times`; and `code_locked` (K4).
- **What it sends:** `verified` (#7) to the wallet named in the owner binding or, for a deployment module, to the module's wallet and, from the Nitro verifier contract, `deploy.order.success` or `deploy.order.failure` (#33) to the seller wallet that placed an order.
- **Which events it emits:** `tee.challenge`, `tee.verify.result`, `tee.verified`, `tee.verifier.times`, `tee.code.selected`, historical `tee.policy`, `tee.code.locked`, in the SNP and TDX verifier contracts `tee.collateral` and, in the Nitro verifier contract, `deploy.result` and `deploy.success`.
- **In which scenarios it acts:** 4.1, 4.2 and 4.10.

Rules:

- **V1.** Fixes what a verifier contract trusts and what it keeps; each verifier contract applies it to every call (scenarios 4.1 and 4.2). Each runs the shared Rust core with a policy fixed in its code: trust roots, TCB admission
  matrix and provider policy A; changes use K4 rather than a new address, with the scope and effective time each
  change announces (K4, T §20.2). State: `admitted` (release id -> measurements, `csp_ids`, `module` and, once retired, `retire_at`),
  `challenges` (caller -> `{nonce, issued_at, expires_at, code}`), `counter` (u64), the collateral cache, `times` (V11), `code_locked` (K4). Every call but `receive` (#19) is refused with `malformed` when the contract's DApp id differs from its deploy's `owner_id` (K1), or when its state is not in the contract's own encoding.
- **V2.** Lets only the contract with the deployer and miner code admit a release; the verifier contract applies it when `admit` arrives (scenario 4.1). `admit` (#2) only from the contract with the deployer and miner code, else
  `unauthorized`: store its measurements, `csp_ids` and `module: bool` in `admitted` (K3); a repeated `admit` of a release replaces them and keeps the release's `retire_at`, so it never undoes a retirement. `retire{release_id,
   retire_at} (#40) only from fixed K3; existing admitted release required. First retirement can be immediate. If existing cutoff has already become effective at this receiver's block_time, reject any overwrite as malformed; edit only before cutoff. At block_time >= retire_at the release cannot verify or renew. Repeat admit never revives it. R6 fresh-admission rule remains distinct.
- **V3.** Gives each caller a fresh one-time number, so an old report cannot be replayed; the verifier contract applies it when `challenge` arrives (scenario 4.2). `challenge{}` (#3; any internal caller, else `unauthorized`: a challenge belongs to the caller's address, which an external message or a callback does not give): set `challenges[caller] = {nonce, issued_at = now, expires_at = now + times.challenge_s, code = none}`,
  replacing any earlier one, with `nonce = SHA-256("tee-verifier/v1/challenge" ‖ 0x00 ‖ contract
  address ‖ caller ‖ block_rand ‖ u64be(counter))`; increment `counter`. A challenge lives `times.challenge_s` (V11).
- **V4.** Optionally caches authenticated public collateral for reuse or native input limits; V5 may instead verify the original collateral directly; the verifier contract applies it when `prepare_collateral` arrives, before scenario 4.2. `prepare_collateral{evidence, collateral}` (#4; SNP and TDX; any internal caller that pays): authenticate the collateral
  under the policy at `block_time` and store it under `cache_key = SHA-256(policy_hash ‖
  collateral_hash)` until `collateral_expires_at`. The standard client attaches the fixed G6 `VERIFIER_PREPARE_VALUE` of 100 SHELL including `CALL_FEE`, with valid surplus retained by the verifier. An authenticated active cache hit stores nothing new and has `CALL_FEE` (0.01 SHELL) as its only contract minimum. A new entry uses the fixed prepare funding and the native state capacity under V7. The verifier pays any storage rent required by the selected AVM profile from its native balance. AVM collects accrued rent on the actual account image before execution. The entry header contributes to its stored footprint. Remaining collateral validity determines cache expiry and does not determine the attachment or a second per-call storage tariff. Either way emit `tee.collateral{caller, cache_key, expires_at}`,
  `caller` the sender's address (64 zero bytes for an external message) and `expires_at` the entry's
  `collateral_expires_at`, so the sender reads the key and the expiry of its entry (§3.1).
  `evidence` is a report of the platform, because a TDX quote carries the certificate chain that
  selects its collateral; the entry keeps only what the collateral proves, and each `verify` still
  checks its own report against it (T §20.3). A TDX collateral must carry `pck_certificate_chain`,
  else `1200 + invalid_tdx_evidence`: the entry keeps that one machine's PCK certificate, and the chain
  inside the hashed collateral gives each machine its own key. `policy_hash` is the core's domain-separated SHA-256 of
  the canonical JSON of the policy fixed in the code (V1) that is in force at `block_time`, with no admitted release in it (`releases`
  and `snp.uki` empty), and `collateral_hash` the core's domain-separated SHA-256 of the collateral. It
  authorizes nothing. Failure: `1200 + VerifyError`, no effects.
- **V5.** Checks the miner's report against the one-time number and the admitted releases; the verifier contract applies it when `verify` arrives (scenario 4.2). `verify{evidence, collateral | cache_key, binding}` (#5; any internal caller, else `unauthorized`, as for `challenge`):
  `challenges[caller]` has `code = none` and is unexpired, else `no_challenge`. An unknown or expired `cache_key` gives `malformed` and leaves
  the challenge unconsumed. Run the core with the
  policy, the admitted releases, `block_time` and that nonce; record the result in `code`, consuming
  the challenge; failure records `1200 + VerifyError`. On success the provider evidence is `vlek` for
  a VLEK report with a `CSP_ID` in its release's `csp_ids`, `module` for a release
  admitted with `module = true`, and `none` otherwise. Emit `tee.verified{wallet = the receiver of V6, miner_pubkey = tee.miner_pubkey, hw_identity = tee.hw_identity, expires_at}` with the expiry of V6. The hardware identity is the field returned by the core: SNP chip id, TDX PPID / platform id, or empty for Nitro; it is not a submitter claim.
- **V6.** Sends a passed report to the seller wallet, with the registration's expiry, or to the deployment module's wallet; the verifier contract applies it after a successful `verify` (scenario 4.2). Effect of a successful `verify`: compute
  `expires_at = min(now + times.registration_s, tee.collateral_expires_at)` (V11), and also at most the release's
  `retire_at` when one is recorded (V2); and send
  `verified{tee, submitter = caller, binding, evidence, expires_at, nitro_epoch}` (#7) to
  `binding.owner_contract` or, with `evidence = module`, to `wallet_address(tee.miner_pubkey)` (G9).
- **V7.** Keeps the verifier contract's storage bounded, so it can always serve new callers; the verifier contract applies it on every write (scenario 4.2). Quotas: admitted releases and their indexes, together with the common state header,
  keep room for 33 releases of the largest admissible size. After reserving the greater of this room
  and their actual encoded size, the remaining account-data space is split equally between the cache
  and challenges, including each section's count. A full cache refuses only `prepare_collateral`;
  a full challenge set refuses only `challenge` and cannot prevent `admit` within the 33 reserved releases.
  Expired entries are deleted on every write; `receive` (#19) changes no state.
- **V8.** Registers deployment modules without a list, so any number of module operators run modules and nobody can fill
  a table; the Nitro verifier contract applies it to a `verify` of a module release (scenarios 4.2 and 4.10). Only a
  release admitted with `module = true` gives `evidence = module` (V5); a miner release never does. The contract
  keeps nothing of a module: its registration lives in the module's wallet, which accepts it only when the caller of
  `verify` is the `owner_contract` of the module's owner binding, the module operator (W3), and which adds it to
  every `deploy_answer` (W4, V12). It has no lifetime and is not renewed. It counts while its `nitro_epoch` is the
  current one (K4), so after a critical `nitro` change every module registers again with a new key (D1). Call #6 is
  retired.
- **V9.** Lists the error codes a verifier contract returns, so a caller can tell why a call failed (scenarios 4.1, 4.2 and 4.10). Codes (§3.2): `unauthorized`, `malformed`, `full`, `no_challenge`, `bad_answer` and
  `1200 + VerifyError`.
- **V10.** Fixes how the other contracts call a verifier contract, so the wallet, the contract with the deployer and miner code and the three verifier contracts agree on every call; each verifier contract applies it to every call (scenarios 4.1 and 4.2). Methods: `tee.admit` (#2), `tee.challenge` (#3),
  `tee.prepare_collateral` (#4), `tee.verify` (#5), `tee.set_times`
  (#26, V11), `tee.deploy_answer` (#32, V12, Nitro only), `lock_code` (#41, K4, input `{}`), `tee.retire` (#40, `retire_at` a JSON integer in the u64 range, chain time in seconds) and, at the wallet, `tee.verified` (#7),
  `deploy.order.success` and `deploy.order.failure` (#33); their ids are those the AVM SDK builder derives from the names. The input
  of each call is one ABI `bytes` value holding one JSON object with exactly the fields of its rule; a
  missing, duplicate or unknown field or a wrong encoding is refused with `malformed`. Exception for exact historical V12 input during compatible in-place transition as V12 specifies; otherwise exact schema. Encodings: 32- and
  48-byte values in lowercase hex; `order` and `nitro_epoch` as JSON integers in the u64 range, `answer` as lowercase hex
  of its variable-length bytes and `answer_sig` as lowercase hex of exactly 64 bytes; an address as `{"dapp_id": <hex32>, "account_id": <hex32>}`;
  in calls #4 and #5 `evidence` is the envelope of T §7.2, and in call #7 it is one of the strings
  `"vlek"`, `"module"` and `"none"`; `collateral` is the core's object `{"kind": ..., "data": {...}}`:
  `snp` with DER in base64, as in `tests/tee-verifier/fixtures/cache_preparation_call.json`, `tdx` with PEM
  chains and hex binary fields, as in `tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json`
  (in call #4 also with the machine's `pck_certificate_chain`, V4), and
  `{"kind": "nitro", "data": {}}` in a Nitro `verify` (Nitro has no `prepare_collateral`); `binding` is the
  owner binding of T §9.2; `tee` is `VerifiedTee v1` (T §20.3) in the JSON form of the AVM
  adapter's output. `admit{release_id, measurements, csp_ids, module}`: `module` is a boolean; `measurements` is `{"os_images": [...]}` on
  TDX, `{"os_images": [...], "uki": [...]}` on SNP and `{"pcr0": [<hex48>, ...]}` on Nitro, with the entries
  in the core's policy form (`os_images` of a policy release, `snp.uki` entries); the `release_id` of each
  `uki` entry equals the `release_id` of `admit`, else `malformed`; `csp_ids` is a list of strings, empty
  except on SNP. A call
  returns no data: its result is its event (§3.1) and, after `verify`, the call #7 of V6. The init
  data is that of K1, and `init` also keeps the deploy's `owner_id` (the GOSH multisig); from them the
  contract computes the K1 addresses of the contract with the deployer and miner code and of the wallets, which the
  sender checks of V2 and V12 and the call #7 use. Event fields: `caller`
  64 bytes (`dapp_id ‖ account_id`); `nonce`, `miner_pubkey` and `release_id` 32 bytes;
  `wallet` 64 bytes; `hw_identity` the compact JSON bytes of the core's `HardwareIdentity` for SNP or TDX,
  empty for Nitro (at most 173 bytes; `tee.verified` totals at most 392 bytes); `expires_at` and
   code u64; challenge_s and registration_s u64 within V11's u32 range. New K4 tee.code.selected has selected_code_id and code_hash as bytes32; historical tee.policy retains the old scope ASCII, effective_at u64 and critical one byte 0 or 1. In tee.release.admitted, release_id and measurements_sha256 are 32 bytes and platform the ASCII bytes of snp, tdx or nitro. For a VLEK report the core returns the authenticated CSP_ID beside VerifiedTee, and the
  verifier contract decides `vlek` against `admitted[release_id].csp_ids` (V5, T §20.3).
  The new call #32 and wallet calls #33 use this same one-`bytes` JSON form to prevent incompatible encodings. The body
  of call #32 starts with 72 bytes, `operator` (32) ‖ `release_id` (32) ‖ `nitro_epoch` (u64, little-endian like every
  ABI integer), which the module's wallet writes (W4); that ABI `bytes` value with the other fields follows them at once
  and ends the body. A body shorter than 72 bytes is `malformed`. In compatible call #33 operator is W4's authenticated operator (lowercase hex32 account ID, never a caller assertion); hw_identity is hex32. The original signed answer retains its original bytes.
  Event `deploy.result` fields are `order` u64, `wallet` 64 bytes (`dapp_id ‖ account_id`),
  `operator` 32 bytes (the module operator's account id), `attempt`, `kind` and `step` u64, `code` 32 bytes, and
  `machine_id_sha256`, `image_id_sha256` and `answer_sha256` 32 bytes each, and `failed_ids`
  4 bytes per `delete_failures` entry of the answer, in its order. `attempt` is in
  1..=4294967295; `kind` is 0 for success and 1 for failure. `step` uses T §22.6's numbers,
  with 4 (`certify`) on success. `code` is the failure's zero-padded ASCII code, or all zeros
  on success. The resource references are SHA-256 of the exact UTF-8 IDs, including SHA-256
  of empty bytes for an absent ID; `answer_sha256` is SHA-256 of the exact TDA1 answer. Each
  `failed_ids` entry is the first 4 bytes of SHA-256(`kind ‖ 0x00 ‖ id`), `kind` being the
  ASCII `machine` or `image` and `id` the exact UTF-8 ID; the module counts a labelled resource
  named there as a deletion debt after a restart (T §22.6). A 4-byte entry suffices: a false
  match only turns a labelled resource of the same order into a deletion debt (it is deleted,
  never reused, and the next attempt orders a new machine), and `answer_sha256` still binds the
  full answer and its exact deletion list. Including the 64-byte topic, 13-byte event name,
  93 field-name bytes and 256 bytes of the fixed values, this event uses 426 aggregate bytes
  plus 4 per deletion failure: at most 426 + 16 × 4 = 490 of the 500, for every allowed ID
  length. The full answer and signature remain in calls #32 and #33, outside this summary.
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
- **V11.** Keeps the lifetimes a verifier contract applies as its data with a GOSH multisig setter, so they are tuned
  without a new contract and the seller wallet, which has no administrator, only copies the registration's expiry;
  each verifier contract applies it (scenarios 4.2 and 4.9). State `times = {challenge_s, registration_s}`, both
  u32 and at least 1; `init` sets the starting values of §6, `{600, 86400}`, and emits `tee.verifier.times`.
  `set_times{challenge_s, registration_s}` (#26) only from the GOSH multisig, the deploy's `owner_id` (K1), else
  `unauthorized`; a value of the wrong form, else `malformed`. Effect: replace `times` and emit
  `tee.verifier.times` with the new values. A changed value acts on the next `challenge` or `verify`; a stored
  challenge or registration keeps its expiry. The input encoding follows N5.
- **V12.** Checks a deployment answer against the registration that the module's wallet adds to it and sends it to the
  seller wallet that placed the order, so no other contract has to check a module key; the Nitro verifier contract
   applies it when deploy_answer arrives (scenario 4.10). The body is W4's existing 72-byte registration stamp (operator, release_id, nitro_epoch) followed by the ABI bytes containing the JSON object {"answer":"<hex>","answer_sig":"<hex64bytes>"}. Parse the signed TDA1 once (T §22.6) and derive order, wallet and module_pubkey from it. Check the actual sender against wallet_address(module_pubkey) (G9), strict signature over the original answer digest, stamp release against the signed module_release_id, current nitro_epoch and the nonzero hardware identity rule. Reject malformed input or bad_answer as before. No duplicate outer order, wallet or key. Effect: emit the deploy.result summary of V10 derived from the
  checked answer and `operator`, and, on success, the bounded `deploy.success` event of V10, and send to `wallet`
  (#33) `deploy.order.success{operator, order, module_pubkey, answer, answer_sig, hw_identity, nitro_epoch}` for a
  success answer, with the `hw_identity` of its `DeployCert` (T §22) and the current `nitro_epoch`, or
  `deploy.order.failure{operator, order, module_pubkey, answer, answer_sig}` for a failure answer. The compatible fresh V12 input is exactly {answer,answer_sig}; during a qualified live transition accept the exact historical five-field input only after verifying the repeated fields against the signed answer. Historical relay uses GOSH_Sandbox_Canon_Changes.md C10.2. A recheck answer (D2, T §22)
  has `order = 0` and is checked and sent like any success answer; a failure answer with `order = 0` is `malformed`, because orders count from 1 (R2) and a failed recheck sends nothing (T §22). The contract keeps nothing;
  the deployment module sends each attempt's answer by D2 and D3 and resolves each attempt at most once; progress to success remains conditional on D3/D4.
  A result acknowledges a pending answer only when its order, wallet, operator, attempt and
   answer_sha256 match the exact answer; D3 reconciles original submission and downstream W6 before any retry, never repeats an unknown or completed outcome. A recheck answer is sent once (D2).

### 5.4 Spot order book

The spot order book of each (model, flags) implements these rules; they act in scenarios 4.3 to 4.8.

- **What it is:** The market of one model and its flags: it lists the sellers' offers, creates a stream contract for each order and passes each top-up to its deal.
- **Why it exists:** Buyers need one place per (model, flags) to find sellers, to order a deal and to top it up, and the market needs one place that keeps the commission and publishes the result of every request.
- **Who deploys it, and when:** Any seller program with its seller's key, at the exact K1 Book address when absent for a valid model and flags=0 (K1, P7). No listing.
- **Who calls it:** Seller wallets `sell`/`withdraw`; buyer wallets `order`/`next`; its streams `closed`/`ended`; AVM exact deploy/transfer callbacks; itself `CODE_UPGRADE` under K4; anyone `reclaim`/`receive` under their rules. No Parameters membership call.
- **What it stores:** Offers by (seller wallet, provider id), `failed`, `order_counter`, `fund_next` (B10).
- **What it sends:** Stream deploy, `fund`, `receive` top-ups, original refunds and its own `CODE_UPGRADE` under K4. No `request_market`.
- **Which events it emits:** `tee.book.created`, `tee.offer.stored`, `tee.offer.deleted`, `tee.stream.deployed`, `tee.stream.failed`, `tee.stream.reclaimed`, `tee.request.closed`, `tee.stream.ended`.
- **In which scenarios it acts:** 4.3 to 4.8.

Rules:

One per (model, flags), deployed by the seller program by an external message at its K1 address, in its own DApp (K1, P7). A deploy to an existing book is refused before `init`; the sender
pays the fees and the rest of the value returns. State: offers by (seller wallet, provider id); `failed`, the
deploys that failed and are not paid back yet, with original aggregate returned amount and the B5 retained original backing/payer opening (B14); minimal in-flight deploy records under B5; `order_counter` (u64); `fund_next` (B10);
No listing state, cached global market values or periodic membership check. The existing Parameters market readers also declare the Book-code event read; no extra polling or control service (K4/N4).

- **B1.** Accepts an offer only from a registered seller wallet and only as its miner signed it; the book applies it when `sell` arrives (scenario 4.3). `sell{wallet_pubkey, registration, offer, signed_at, offer_sig}` (#9):
  the sender is `wallet_address(wallet_pubkey)` (G9), else `unauthorized`; the Book has a valid B13 numeric market snapshot; the full signed provider endpoint is canonical under T §4; `registration.expires_at > now`, else
  `not_active`; `p_cached <= p_input`, else `malformed`; `offer_sig` verifies under `registration.miner_pubkey` over
  the G10 preimage with this book's address, `wallet_pubkey`, the offer body and `signed_at`, else `bad_offer`;
   signed_at strictly increases for this pair; exact signed expires_at > now, <= signed_at+current offer_lifetime_s and <= registration.expires_at. New compatible signed sell includes add_slots:u32, slot_backing:u128, expires_at:u64, boost_previous_signed_at:u64 and boost_through:u64 in G10/G12. add_slots=0 is renewal only of existing remaining slots; a new offer needs positive add_slots. slot_backing positive and sufficient for one actual required G8 allocation. An existing outstanding allotment cannot change unit: withdraw and reconcile it first (P8). Attach exactly the additional backing add_slots*slot_backing plus incremental actual native storage/effects; surplus is not capacity and returns under G6. Reject overflow or insufficient funds. Verify signed original fields, not owner-provided capacity alone; measured seller must enforce P8 across all Books. Prevent replay after exhaustion/withdrawal: retain last accepted signed_at and the maximum still-live signed expiry of all accepted versions (one replay horizon) for this offer identity while any older signature could execute. The signer may not issue overlapping successors with a shorter expiry; the Book rejects any successor that would shorten that horizon. If a nearer eligibility cutoff requires withdrawal, do not renew at a shorter overlapping expiry: withdraw, reconcile, retain the previous replay horizon and do not release an unresolved signed increment until its native outcome/orderability is reconciled. A repeated/stale signed increment cannot create a new allotment after deletion. An expired offer does not carry its old slots into a new sell: reconcile/remove old backing, require a new positive increment from P8. Prune the tombstone only after that maximum replay horizon and reconciliation of the old outcomes. Do not retain lifetime history.
- **B2.** Store or replace the authenticated offer for (sender, provider id), with exact signed expiry, stored_at=now and original frozen slot_backing. Keep remaining authorized allotments from previous version and add exactly add_slots newly authorized funded allotments; a renewal cannot restore consumed slots. Remaining funds attributable to allotments are count × slot_backing; derive count from this exact relation or store count, not a second accounting ledger. On order decrement one full allotment regardless of current native fee. For eligible old offer renewal compute only B §2's completed proved interval and forward it through the existing wallet offer notification; no speculative credits. Store and return the actual exact endpoint in the offer, indexed by its derived provider digest with full-byte equality. Retain the bounded tee.offer.stored field set, with provider:Data32 instead of the former slug; open endpoint and other signed fields from the authenticated linked v3 sell. Prices, endpoint and context_length remain frozen per offer. No Parameters pair check. A signed offer authorizes bounded reserved capacity, not a promise of future provider uptime. On known loss of qualification stop new work and withdraw (P8); Book rejects expired/unfunded/consumed offers.
- **B3.** Lets a seller take one of its offers down at once and is the one way an offer leaves the book; the book applies it when `withdraw` arrives, when it deletes an expired offer (B7) and when its final funded slot is consumed (B5) (scenarios 4.3 and 4.4). `withdraw{provider}` (#10), with `provider` encoded as `u32le(32) ‖ endpoint_digest[32]` (G12), deletes the offer for
  (sender, provider id) if present. A malformed provider field is refused with `malformed`. Deleting an offer removes it,
   emits tee.offer.deleted{seller_wallet, provider, signed_at} with the raw Data32 endpoint digest and returns the available backing net of actual native return cost under G6.
- **B4.** Accepts an order only for an unexpired offer and with enough money; the book applies it when `order` arrives (scenarios 4.4 and 4.6). `order{seller_wallet, provider, buyer_pubkey, buyer_box_pubkey, prices, context_length}` (#11), with `provider` encoded as `u32le(32) ‖ endpoint_digest[32]` (G12), the prices and context length the
  buyer expects, and a fresh one-time X25519 public key `buyer_box_pubkey` of 32 bytes, else `malformed`; the Book has a valid B13 numeric market snapshot; the offer for (seller wallet, provider id) exists and is unexpired, else `no_offer`; the offer's prices and `context_length` equal the
  order's, else `terms_changed`; the
   buyer funds at least G3 worst-case principal/commission and G6/G8 native obligations. Require at least one remaining seller-authorized slot with its frozen slot_backing sufficient for the actual current G8 required backing, else not_covered. Never increase slot count from a reduction in current fees. Refund refused order under G6.
- **B5.** Consume one whole frozen slot_backing allotment from the selected offer's remaining authorized slots; no repricing can create another slot. Refuse if the allotment no longer covers actual G8 required seller backing; delete exhausted offer. Increment order_counter and deploy Stream with S1 original deal_money=m and handover_backing=one frozen allotment. Buyer funds native Book-side deploy/init/callback costs from m (actual committed debit and required reserve); seller backing remains the original seller allocation, available to protect buyer under S5/S9. Do not subtract these costs from both. Send buyer remainder plus backing. Keep minimal in-flight record keyed by exact Stream address/callback identity with backing and payer split, original counter and recoverable original terms reference; on failed Init retain missing original backing alongside failed aggregate until B14, on success send actual unused buyer-funded deploy reserve immediately to the exact original Stream through an ordinary native receive, then discard the in-flight deploy record. Do not retain a separate forwarding receipt, refusal state or retry ledger. S5 distributes any actual balance received according to its original buyer/seller waterfall even if the Stream is done. Retain the exact endpoint opening in the original in-flight record until successful Init or failed-deploy liability resolution. The compact deploy event plus authenticated original Init or retained original S1 is sufficient to reconstruct S1; extended covered record follows X11.4. No full ordinary deal registry. Emit existing bounded tee.stream.deployed. A matching native callback records actual outcome/return; successful callback is not a free Book credit. On failure emit tee.stream.failed and retain aggregate for B14. To keep the event bounded, the one field terms of tee.stream.deployed is the raw concatenation
  `stream_account_id` (32), `seller_wallet` (64), `buyer_wallet` (64), `buyer_pubkey` (32), `buyer_box_pubkey` (32),
  `miner_pubkey` (32), `tls_spki_sha256` (32), `prices` (three u64be), `context_length`, `closing_s`,
  `stream_idle_s`, `commission_bp`, `order_counter` (each u64be), `deal_money` (u128be), `u8(32) ‖ SHA-256(exact provider endpoint ASCII)` (G10).
  The stream address is `dapp_id ‖ stream_account_id`, with `dapp_id` from the emitting book's address (the
   event topic, §3.1 and K1). Readers open the exact endpoint and backing from authenticated S1 or the retained original record, verify the digest and reconstruct the exact K1 address before P10/P16/C2. The event stays 64 + 19 + 5 + 368 + 1 + 32 = 489 aggregate bytes. Do not include the full URL or certificate in the event.


- **B6.** Publishes the result of every request as soon as it is known, so buyer clients can rank offers; the book applies it when `closed` arrives (scenarios 4.4, 4.5, 4.7 and 4.8). `closed{n, entry, seller_wallet, prices, provider_id}` (#15, G12) only from a stream contract of this book (G9), else `unauthorized`; `prices` are the deal's three prices (S1), from which the book counts a paid request in its Boosts price benchmark (`specs/TEE_Boosts_NACKL.md` §3); the SHELL attached to it is the commission
  (S3) and stays in the book's actual balance for authorized uses under B9/B10: emit
  `tee.request.closed` with the sender as `stream`, `seller_wallet`, `n`, the entry and `commission` (u128, the actual attached SHELL, zero when none is attached),
  then apply B10. The book keeps no history: the buyer client reads it from these
  events (C1).
- **B7.** Keeps the book's storage bounded with a few deletions per write, so offers that expire together never stop the book; the book applies it on every write (scenarios 4.3 and 4.4). Besides the offer that a `withdraw` or an `order` deletes (B3, B5), each write deletes the expired offer with the earliest `expires_at`, if any, excluding offers whose seller wallet is the sender (B3), so expired offers leave at the pace of the writes; while there is still no room for the offer of a `sell` or for the failure of an `order`'s deploy (B5), it deletes the next expired offers in that order, and if none is left and there is still no room, it refuses with `full`. The owner's ceiling of 2,000 live offers per book is a policy ceiling, refused with `full`, not a capacity: actual capacity is the book's state byte bound, counted with the room reserved for the failure of every in-flight deploy (B5), and its outstanding obligations; there is no other live-offer cap. An expired offer is never matched (B4). Remove its original backing under B1/B3 and send the available amount to its original seller wallet by ordinary native receive, with the applicable approved fixed outgoing funding under G6, without classifying the route or calculating its actual fee. Do not retain a payment receipt, refusal/retry record or a confirmation gate on a new valid signed sell. Never carry expired backing into a new sell as fresh capacity. Preserve the maximum still-live replay horizon under B1.
- **B8.** Lists the error codes the book returns, so a caller can tell why a call failed (scenarios 4.3, 4.4 and 4.8). Codes (§3.2): `unauthorized`, `malformed`, `not_active`, `full`,
  `not_ready`, `not_covered`, `no_offer`, `terms_changed`, `bad_offer`, `closed`.
- **B9.** The referral rule is GOSH_Sandbox_Extensions.md X7. Only the free surplus after protected balances, actual native obligations and B10 may fund a referral; no fixed additional fee reserve.
- **B10.** After a canonical `closed` with a valid B13 snapshot, use its fixed N2 values `BOOK_KEEP` and `TOP_UP`. Compute free native balance after the other effects of this execution, protected offer backing, actual failed-deploy returns and actual in-flight deploy exposure, counting each once. If `TOP_UP` is positive and free balance exceeds `BOOK_KEEP` plus `TOP_UP` and its approved fixed outgoing funding under G6, send `TOP_UP` by ordinary `receive` to the shared contract at `fund_next`. The order is SNP, TDX and Nitro verifiers, code-store, mining root, Parameters, then back to the first. Advance `fund_next` only with the committed source send. Apply B9 after B10, counting the top-up and its fixed outgoing funding once. No other party's principal funds the transfer. Native execution supplies the actual outcomes and returns under G6/G11.
- **B11.** Passes a top-up to the open deal, so a session stays with its seller; the book applies it when `next` arrives (scenario 4.8). `next{stream}` (#20): `stream` is another address in the book's DApp, else
  `unauthorized`. Effect: send all of it with `fund{payer}` (#21) to `stream`, `payer` being the sender; the stream contract checks it (S7). The book needs
  no offer for this: the deal keeps the selected offer's prices, context length and provider id (S1). A refused `next` returns its
  money, less the fee of that return.
- **B12.** Publishes the end of a deal, so buyer and seller see it; the book applies it when `ended` arrives (scenarios 4.6 and 4.7). `ended{handover, seller_wallet}` (#22) only from a stream contract of this book (G9), else `unauthorized`: emit `tee.stream.ended` with the sender as
  `stream`, `seller_wallet` and `handover`; the attached SHELL stays in the book's balance.
- **B13.** A canonical successful Book Init retains model_hash and flags=0 and emits tee.book.created{model_hash,flags}. No whitelist/listed bit, direct listing decision, request_market, initial reply, membership funding or callback. Read the exact Parameters internal event tee.params.market, class 0x0fdd0f8eb92c016d, full K1 source (N4). The latest event visible in the message's native block-start snapshot and committed thread references governs. Declare the read on sell, order, receive and forwarded closed as before; a `sell` or `order` without a valid numeric snapshot is refused with `not_ready`; `receive` and forwarded `closed` preserve the actual received value and existing obligations. Without a valid numeric snapshot B10 sends no top-up. Freeze new deal economics and offer expiry at acceptance. Existing obligations keep their S1 terms. All canonical Books have equal access to the numeric event.


- **B14.** Pays back the money of an order whose deploy failed; the book applies it when `reclaim` arrives (scenarios 4.4 and 4.6).
  `reclaim{counter, terms}` (#42) from anyone, with the order's `order_counter` and the fields of its stream's
  terms in S1 order, with `provider` encoded as `u32le(len) ‖ provider` (G12). The book refuses a malformed body
  with `malformed`, re-encodes the terms as S1 init data using `u8(len) ‖ provider`, and derives the K1 stream
  address using that init data and `u64le(counter)` as salt. That address is in `failed`, else `closed`.
   Preserve the aggregate native returned amount until the opening matches. Reconcile the original deploy and original seller handover_backing and buyer deal_money from S1. One funded reclaim atomically removes the actual failed-deploy return and its original backing record, allocates that returned aggregate to the original seller up to its original backing and then the remainder to the original buyer, and emits tee.stream.reclaimed. Send each positive allocation by ordinary native receive, with the applicable approved fixed outgoing funding under G6, without classifying the route or calculating its actual fee. The voluntary caller funds its own call and any uncovered route cost; its attachment does not become returned principal. Do not retain paid/pending/send counters, payment receipts or a retry ledger, and do not invent an unpaid claim when the actual returned aggregate is exhausted. A repeated reclaim for that failed deploy is closed. B5's ordinary retained record supplies handover_backing even if child Init failed; authenticate linked original deployed event and record to reconstruct S1, verify address and compare both owners. On successful deploy unused reserve attributable to buyer is sent only to original Stream under B5/W2, not directly to buyer and not free Book surplus. Use actual aggregate failed-return split/waterfall without inventing returned principal.

### 5.5 Stream contract

The stream contract of each deal implements these rules; they act in scenarios 4.4 to 4.8.

- **What it is:** The contract of one deal: one session of a buyer with one seller and one provider. It holds the buyer's money ahead of the session's requests.
- **Why it exists:** It pays the seller exactly for the certified tokens of each request and returns the rest when the session ends, so neither side has to trust the other, and the session stays with one seller, whose provider cache stays warm.
- **Who deploys it, and when:** The spot order book, when it accepts an order (B5).
- **Who calls it:** The book: `fund` (#21) adds money; the seller wallet: `handover` (#35) publishes the encrypted endpoint, and again with a new one; the seller wallet: `invoice` (#13) asks for payment; the buyer or seller wallet: `refusal` (#14) reports a refusal; the buyer wallet, the seller wallet with the reason `key_change`, or anyone after the idle time or the closing time: `close` (#17) stops or ends the deal; anyone: `receive` (#19).
- **What it stores:** The deal's terms, the request numbers already paid or refused and whether it is closing or ended: `model_hash`, `buyer_wallet`, `buyer_pubkey`, `buyer_box_pubkey`, the seller's wallet, keys, prices, `context_length` and `provider`, `closing_s`, `stream_idle_s`, `commission_bp`, `deal_money`, `used`, `last_activity`, `ends_at`, `done`, `handover_sent`; and the totals of the current small mining epoch (S10).
- **What it sends:** The payment of each invoice and `paid` (#16) with the paid work of an epoch (S10) to the seller wallet, `closed` (#15) for each finished request and `ended` (#22) to its book, the money of a `fund` that it does not take to its payer (S7) and, when it ends, the refund to the buyer wallet and, after a deal without a handover, the rest of the handover fee to the seller wallet (S5).
- **Which events it emits:** `tee.stream.funded`, `tee.stream.refunded`, `tee.stream.closing`, `tee.stream.handover`. The result of each request is published by the book (B6).
- **In which scenarios it acts:** 4.4 to 4.8.

Rules:

One per deal, deployed by its book. It holds the buyer's money ahead of the deal's requests. It keeps no record of
a request before its certificate arrives: the seller program admits requests from its own state (P10), and the
stream contract only pays or records each certificate once.

- **S1.** Ensures that only the book creates a stream contract and fixes the deal's terms; the stream contract applies it when it is deployed (scenario 4.4). `init` accepts only a deploy from the contract that created its DApp,
  the book (G9); an external deploy makes an unused copy (K2), which keeps nothing and refuses every call. Terms: `model_hash,
  buyer_wallet, buyer_pubkey, buyer_box_pubkey`, the seller `{seller_wallet, miner_pubkey, tls_spki_sha256, prices[3],
  context_length, provider}`, the deal's times `closing_s` and `stream_idle_s` and its `commission_bp`, the book's values when it created
  the deal (B5, B13), and `deal_money`, the money the buyer sent with `order`. Later changes to the book's values
   leave terms in force. New compatible Init appends handover_backing:u128 after deal_money:u128 to the original terms in the same order, 360 + 1 + len bytes; keys, hashes and two addresses as bytes, prices u64, context_length u32, u8(len) ‖ exact canonical provider endpoint (1..255 ASCII bytes), closing_s/stream_idle_s/commission_bp u32, deal_money and handover_backing u128, all integers little-endian. Keep historical original Init for existing accounts. B14 and G12 use precisely this encoding; readers recover endpoint and backing from authenticated native Init or retained original opening linked by stream address, verify the compact event's endpoint digest rather than extending the 489-byte event.
  State: `used` (the highest request number already paid or refused and which of the 1,023 numbers below
  it were; every lower number counts as used), `last_activity`, `ends_at` (none
  until the first `close`), `done`, `handover_sent = false` and the totals of S10. `init` sets `last_activity = now` and emits
   tee.stream.funded with actual buyer-funded portion received: deal_money less actual Book-side buyer-funded deploy charges/reserve/callback obligation not returned yet; separately retain original handover_backing (B5/G8). Returned buyer-funded deployment reserve arrives at the exact original Stream via W2 under B5. It is not a new purchase or direct Book-to-buyer refund; S5 distributes it, including after done. For no handover cumulative completed buyer principal never exceeds original deal_money; reserve returns from successful payouts are unencumbered only after that payout's original outcome.
- **S2.** Stops a buyer from being charged twice or for a wrong certificate; the stream contract applies it when an invoice arrives (scenarios 4.4 and 4.8). `invoice{registration, n, cert}` (#13): the sender is `seller_wallet` (G9),
  else `unauthorized`; `handover_sent`, `n` is not in `used`, not `done`,
  and `now <= ends_at` if the deal is closing, else `closed`; `registration.miner_pubkey` is the seller's and
  `registration.expires_at > now`, else `not_active`; TMU3 under the seller's `miner_pubkey`, `status ∈ {1, 6}`,
  `context` equal to G1 for this stream and `n`, this `model_hash`, `cached <= input`, else `bad_cert`.
- **S3.** Pays the seller for the tokens of one request and the book its commission, never more than the deal's worst case, and keeps the rest for the next ones; the stream contract applies it after S2 passes (scenarios 4.4 and 4.8). Effect of `invoice`, in this order, in one transaction:
  1. Add `n` to `used`; set `last_activity = now`.
   2. Determine available funds under G6/G8 after actual prior native debits, protected close obligations and other outstanding exposures, without charging them twice. Set aside one `ROUTE` from the deal balance for the invoice's required `market.closed`, including for a zero payment. Return `not_covered` without closing `n` if the deal cannot fund this report while preserving the final-close funding.
   3. Choose the largest payable pay not above G3 due, G3 maximum and available funds that covers the approved fixed funding for the proposed outgoing effects, preserving seller principal priority and the existing commission cap. Commission is min(ceil(pay × commission_bp / 10000), available remainder after seller payment and required native effects).
   4. Send a positive pay to seller_wallet by ordinary native receive and count that amount as sent. Send closed{n,entry,seller_wallet,prices,provider_id} once to the Book with the actual commission and entry.amount=pay. These outputs request no application settlement receipt. Refusal and zero payment send no seller payout. X7 uses the authenticated original B6 and actual ordinary seller payment for referral attribution.

  The caller pays its own gas. The rest of the money stays in the deal. A refusal (S4) sends `closed` with nothing
  attached.
- **S4.** Records a refusal, so the refused request costs the buyer nothing and is never paid later; the stream contract applies it when a refusal arrives (scenario 4.5). `refusal{n, cert}` (#14) from `buyer_wallet` or `seller_wallet`, else `unauthorized`; `handover_sent`, `n` is not in
  `used`, not `done`, and `now <= ends_at` if the deal is closing, else `closed`; TMU3 under the seller's
  `miner_pubkey`, `status ∈ {3, 4, 5}`, G1 `context` for this stream and `n`, this `model_hash`, else `bad_cert`.
  Effect: add `n` to `used`; set `last_activity = now`; send `closed{n, entry, seller_wallet, prices, provider_id}` (#15, G12). A refusal
  pays nothing.
- **S5.** Closes the deal in two steps and settles the original buyer and seller entitlements under S5/S9 without taking a certified answer's payment from the seller; the stream contract applies it when `close` arrives (scenarios 4.6 and 4.7). `close{reason}` (#17), where `reason` is a u8: `0` for the closes of the buyer wallet and of anyone, `1` `key_change` only from the seller wallet, else `unauthorized`; another value is `malformed`. In this order:
   1. Done refuses new deal funding and invoices; a repeated close returns `closed` (1006), without another allocation, work delivery or ended notice. No nominal unpaid principal, refusal debt or payout retry state survives final close; without handover the Stream retains the remaining original buyer and seller allocation bounds solely for the actual late B5 reserve below.
   2. When closing and now > ends_at, set done once and send the outstanding work under S10 if its approved fixed outgoing funding is available. Allocate only the actual available native funds in this execution, deducting the approved fixed outgoing funding of each final output once (G6). After handover, send the available buyer funds to buyer_wallet. Without handover, return up to original deal_money to buyer_wallet first, then return the available remaining seller backing. Send each payable positive allocation once by ordinary native transfer, and send ended{handover=handover_sent,seller_wallet} once without a settlement receipt. Exhausting the actual balance or having too little for an allocation's own fixed outgoing funding creates no claim on future top-ups.
  3. A deal that is not closing: from the buyer wallet at any time, from the seller wallet at any time with
     `reason` 1, or from anyone when `now > last_activity + stream_idle_s`, set `ends_at = now + closing_s` and
     emit `tee.stream.closing{ends_at, reason}`; from then on the deal takes no
     new money (S7), and invoices and refusals are accepted until `ends_at` (S2, S4).
  4. Otherwise `not_expired`.

   **Actual late B5 reserve only.** If a new Stream is already done when an ordinary non-callback `receive` from its exact VM-authenticated originating Book brings actual unused buyer-funded B5 deploy reserve, return only that actual incoming SHELL, capped by the post-native available balance and net of the fixed applicable G6 outgoing funding: after a handover all of it to the original buyer; without a handover allocate to the original buyer up to its remaining original deal_money, then to the original seller wallet up to its remaining original handover_backing. Decrease each bound in the source execution by the part it allocates. Send each payable positive part once. A bound creates no claim on unrelated funds and records no recipient outcome. Do not allocate unrelated old balance, reopen the deal, create a nominal unpaid claim or require a repeated close. An arbitrary sender's top-up, an automatic native failure refund or a callback is not this B5 ownership proof. Deduct only the fixed applicable G6 outgoing funding and unresolved distinct exposure under G6/G8; a caller-chosen reserve cannot reduce the refund. For buyer accounting the buyer's available funds are the actual balance of its own wallet; S5 final refund, S7 returns and B14 reclaim arrive there by W2 and need no association with an original transfer. The Stream's outgoing intent or ended event is not receipt of funds. No additional refund event, destination field or contract ledger is required; ordinary S7 event encoding stays unchanged. Protect buyer principal without handover within the funded window; late rent/unknown future network charges are not unconditionally guaranteed.
- **S6.** Codes (§3.2): unauthorized, not_active, closed, bad_cert, not_expired, malformed, bad_handover and not_covered. A first handover whose positive backing transfer cannot fund the approved fixed outgoing funding of its `receive` (G6) returns not_covered without committing the handover.
- **S7.** Adds money to the deal and restarts the idle time; the stream contract applies it when `fund` arrives (scenario 4.8). `fund{payer}` (#21) only from the book, else `unauthorized`; with `payer` = `buyer_wallet`, `handover_sent`, not closing and not `done`:
  set `last_activity = now` and emit `tee.stream.funded` with the money that came in. Otherwise it sends the money, less
  the fee of that return, to `payer`, changes no state and emits `tee.stream.refunded` with the money sent back; a refusal could not send it (§3.2).

- **S9.** Publishes the endpoint only for the buyer, as a fact signed in the seller's TEE, returns the handover fee to the seller, and lets an open deal follow a new endpoint; the stream contract applies it when `handover` arrives (scenario 4.4).
  `handover{enc, ciphertext, miner_sig}` (#35; method `tee.stream.handover`): only from the deal's seller wallet,
  else `unauthorized`; the deal is not `done` and, if it is closing, `now <= ends_at`, else `closed`; `enc`
  is 32 bytes, `miner_sig` 64 bytes and `ciphertext` from 16 to 299 bytes, else `malformed`; `miner_sig` verifies
  under the deal's `miner_pubkey` over `SHA-256("tee-market/v1/handover" ‖ 0x00 ‖ this address ‖ enc ‖ ciphertext)`
  (T §10.11), else `bad_handover`. Emit
  `tee.stream.handover{enc, ciphertext, miner_sig}`; the first time, also set `handover_sent = true` and send
   the unused original seller handover_backing less the approved fixed outgoing funding of its `receive` (G6). Count the amount as sent in this execution; the output requests no application receipt. A positive payout must be funded before committing the first handover. A later handover sends no payment.
  Store none of those fields. The seller wallet pays the gas. The event uses
  `64 + 19 + 22 + 32 + 64 = 201` bytes and the ciphertext, 16 bytes longer than the address (T §10.11), so at most 500 bytes, the AVM limit of §3.1. The flag starts false at `init`; the byte fields use raw bytes in the event and lowercase hex in the call.

- **S10.** Reports the deal's paid work to the seller's Boosts contract once per small mining epoch of 300 s, so that
  NACKL mining can reward what was sold in it; the stream contract applies it to every accepted call (scenarios 4.4 to 4.8).
  It keeps the totals of one epoch: `epoch = floor(now / 300)`, the `input`, `cached` and `output` tokens, `amount` (the sum of
  `pay`) and `commission` of the invoices (S3) and the numbers `paid_n` of invoices and `refused_n` of refusals (S4). A contract
  does nothing by itself, so a `handover`, `invoice`, `refusal`, `fund` or `close` that it accepts in a later epoch first sends
  `paid{model_hash, totals}` (#16) to the seller wallet and starts empty totals; the `close` that ends the deal (S5) sends
  them too. Totals without a paid amount are not sent, nor is a delivery that the balance does not cover. `paid`
  carries no money: the seller wallet pays what its Boosts contract needs for this work (W7).

The former rule on requests that ended without a certificate is removed: no request has an on-chain record before
its certificate, so none can expire. Its id is not reused.

### 5.6 Boosts contract and mining root contract

The Boosts contract of each wallet and the mining root contract implement these rules; they act at the end of scenario 4.4.

- **What it is:** One Boosts/Mamaboard and locked NACKL balance per trading wallet; one native mining root, which is the network's configured NACKL system minter. Existing paid inference work flows via S10/W7 to Boosts and root; B §§2–6 is the operating reward rule. Deployment, exact K1 identity, messages and events follow B and G12; no other reward authority.

Rules:

- **M3/M4.** Use TEE_Boosts_NACKL.md §§2–6 for availability credits, actual paid work and native NACKL claim/mint/forward. Only authenticated own wallet forwards work; self-buy remains allowed under existing owner decision; no extra per-user Miner or reward contract. Mining-only provider eligibility is governed by NACKL holders under B §5; it never gates market admission or ordinary payment.

The former rules M1 and M2 of the mining contract are removed: the work goes to the seller's Boosts contract (S10, W7). Their ids are not reused.

### 5.7 Wallet

Every standard wallet implements these rules, and the seller wallet also holds the registration; they act in every scenario in which a seller or a buyer calls a contract.

- **What it is:** One standard contract controlled and upgradeable by its owner key under K4/W1; buyers and sellers each have one.
- **Why it exists:** Every call of a buyer or a seller goes through it, all money goes to it, and a seller's wallet holds its miner's registration.
- **Who deploys it, and when:** Its owner, with the owner's key, by the external message that creates the owner's own DApp, before the first use (K1); a module operator deploys its deployment module's wallet after each module start (D2). Its address follows from the code and the key (G9).
- **Who calls it:** The key holder sends one message with `send` (#18) or signs the existing native self-upgrade under K4. A verifier contract calls `verified` (#7) to store a registration. The Nitro verifier contract answers the wallet's order with `deploy.order.success` or `deploy.order.failure` (#33). A stream contract reports its deal's paid work with `paid` (#16). Anyone can pay SHELL in with `receive` (#19). AVM delivers the native callbacks requested under G11 (#44).
- **What it stores:** The key, the miner's registration, the machine of the latest `deploy.order.success`, the proven hardware identity and, in a deployment module's wallet, the module's registration: `key`, `registration`, `machine`, `proven_hw` and `module`, with the applicable `nitro_epoch`. The W6 machine record also retains the last accepted paid (operator, order), signed provider/machine-ID digest and certification time; retain that lineage and metadata across Nitro epochs, invalidating only old hardware authority. Native balances/rent are accounted by the runtime; preserve the approved wallet accrued-Boosts-rent payment clock and fixed purchase funding under W7/B §5. No other parallel fee ledger.
- **What it sends:** The wallet forwards the key holder's signed calls and requests native callbacks according to G11. It sends `challenge` and `verify` to a verifier contract, `sell`, `withdraw`, `order` and `next` to a book, `handover`, `invoice`, `refusal` and `close` to a stream contract, and `order` to an order contract. A deployment module's wallet sends `deploy_answer` to the Nitro verifier contract. The wallet deploys its canonical Boosts at Init, with the funding specified in W1. It also sends that contract's native balance top-up with `receive` (#19) and `boosts.paid` (#43) (W7).
- **Which events it emits:** `tee.registration`, `tee.machine`, `tee.wallet.boosts_dropped`, `tee.wallet.sent` (W1), `tee.call.failed` (G11) and, from a deployment module's wallet, `tee.module.active`.
  For each `receive`: `tee.received` (W2).
- **In which scenarios it acts:** All of 4.2 to 4.8, and 4.10.

Rules:

One standard code for buyers and sellers, at `wallet_address(key)` (K1, G9).

- **W1.** Lets only the key holder make the wallet send a message, and only once; every wallet applies it to each signed message (all scenarios). `send{to, method, body, value, fuel}` (#18): an external message whose signing key equals
  the wallet's key, else `unauthorized`; a send whose method is boosts.paid (#43) or boosts.counts (B §2) is refused with unauthorized: these trusted work and earned-interval messages may be emitted only by wallet code after the authenticated Stream or Book path (W7/B §2), never by owner-signed generic forwarding; send one owner-requested business internal message (with any accrued Boosts rent carried by the first actual Boosts message under W7/B §5) and emit
  `tee.wallet.sent{nonce, to, value}` with that message's native ingress nonce, a u64, for business/event correlation. AVM owns external authentication, ingress nonce/replay and execution ordering; the wallet must not maintain a second permanent nonce floor merely to repeat those guarantees. Use the existing SDK native signing/nonce/expiry rules and observe the relevant finalized business fact under G6/P19. W6's one unresolved ordinary deployment purchase is a distinct business association, not generic wallet-send serialization. A Wallet self-upgrade is the native reserved `avm.code_upgrade` under K4, authorized by its owner and native same-package/atomic selection rules. Publication or an arbitrary internal message cannot upgrade a Wallet.
  For `boosts.buy`, `boosts.get_reward`, `boosts.propose`, `boosts.vote`, `boosts.vote_reclaim`, `boosts.withdraw`, `boosts.migration_check_key`, `boosts.migration_set`, `boosts.migration_fund`, `boosts.migration_cancel`, `mining_vote.finalize` and `book.eligibility_sync`, the outgoing receiver reserve is `MINING_FUEL` regardless of the signed `fuel` field. Other signed sends forward the owner's `fuel`. The fixed reserve does not itself request a W1 callback. G11 applies to the actual business call and original signed request.

  Wallet Init sends one native deploy to its canonical K1 Boosts in the chosen mode. It attaches `BOOSTS_DEPLOY_FUNDING` = 5,000,000,010 SHELL base units to the child constructor. Native `INIT_FEE` uses 10 units and leaves 5 SHELL in ordinary attached value. Any receiver credit required by G6 is additional. `WALLET_BOOSTS_FUNDING` is `BOOSTS_DEPLOY_FUNDING + MINING_ROUTE` = 5,000,100,011 base units for the child and its paid route. For an external Wallet Init using published code, also fund the Wallet's own receiver reserve and account Init fee. Code publication is a separate native operation.
- **W2.** Lets anyone send SHELL to a contract of the market; every contract of the market applies it (G6, B10). `receive{}` (#19) accepts SHELL from anyone and never fails; a wallet emits `tee.received` for it. In a
  stream contract it adds to the balance and is not deal money: it emits no `tee.stream.funded` and restarts no idle time (S7). The seller wallet is the `owner_contract` of the owner binding; it receives the
  earnings.
- **W3.** Stores a miner's registration in its seller wallet only after a passed report and a valid owner binding; the seller wallet applies it when `verified` arrives (scenario 4.2). Registration. `verified{tee, submitter, binding, evidence, expires_at, nitro_epoch}` (#7) only from the three
  verifier contracts' K1 addresses, else `unauthorized`. The wallet checks, in order:
  `submitter` is this wallet, the binding's `owner_contract` is this wallet, its `network` is the
  GOSH DApp id (K1), its `miner_pubkey` equals `tee.miner_pubkey`, and `miner_sig` passes Ed25519
  `verify_strict` over the 220-byte binding digest (T §9.2), else `bad_binding`; for TDX and SNP the
  manifest has `tools.seller.wallet_ed25519` equal to the wallet's key and
  `tools.seller.tls_spki_sha256`, else `bad_manifest`; for TDX and SNP, `evidence` is `vlek`, or `none` with
  the hash of `tee.hw_identity` (the `hw_identity` of T §22) and `nitro_epoch` both equal to those of the wallet's
  `machine` (W6) or of its `proven_hw`, else `no_provider_evidence`; after a critical `nitro` change the machine needs
  a new deployment answer through `recheck` (T §22). Then it stores `registration = {miner_pubkey, tls_spki_sha256, platform,
  release_id, issued_at = now, expires_at}`, with the `expires_at` the verifier contract computed from its
  actual V6 expiry including collateral and applicable retirement; the wallet has no lifetime of its own,
  replacing any earlier one, and with `none` on TDX and SNP sets `proven_hw` to the one that matched; `vlek` sets none.
  One wallet has at most one registration, so a new miner key replaces the old one. One active mining CVM per trading wallet. Users may create and fund as many independent trading wallets and order as many paid machines as desired; no account-level limit or user identity mapping. Distinct wallets have independent Boosts/Mamaboard/locked NACKL (B §§1–5). No assumption that multiple keys imply separate provider capacity. For a replacement using the same wallet, W1 permits only one unresolved ordinary mining deployment order at a time; original native outcome must be reconciled before another. R2 itself does not impose a user/account cap.
  With `evidence = module`, only from the Nitro verifier contract, else `unauthorized`, the wallet instead checks that
  `tee.miner_pubkey` and the binding's `miner_pubkey` are this wallet's key, `submitter` is the binding's
  `owner_contract`, whose `dapp_id` equals its `account_id`, `network` is the GOSH DApp id and `miner_sig` passes as above,
  else `bad_binding`. Then it stores `module = {operator = the account id of that owner_contract, release_id,
  nitro_epoch}`, replacing any earlier one, with no expiry, and emits `tee.module.active{module_pubkey, release_id,
  operator, nitro_epoch}` (three 32-byte values and a u64, 227 bytes in all).
- **W4.** Ensures that offers and invoices carry the wallet's true registration, which the book and the stream contract rely on; the seller wallet applies it when it sends `sell` or `invoice` (scenarios 4.3 and 4.4). Offers and invoices. `send` with method `sell` or `invoice` is refused unless the stored
  registration has `expires_at > now`, else `not_active`; for those two methods the wallet itself
  writes its stored registration as `registration` and, for `sell`, its key as `wallet_pubkey` into the body (G12),
  over anything the caller put there; a body too short for them is refused with `malformed`. `send` with method `tee.deploy_answer` is refused unless the wallet stores
  `module`, else `not_active`; the wallet itself writes `module` into the first 72 bytes of the body (V10), over
  anything the caller put there; a body shorter than 72 bytes is refused with `malformed`.
- **W5.** Lists the business error codes a wallet returns (§3.2): `unauthorized`, `malformed` (a body of another form than G12 fixes), `not_active`, `bad_binding`, `bad_manifest`, `no_provider_evidence`, and `not_covered` only for a separate required business funding obligation (e.g. Boosts under B §5), not for the native affordability of an ordinary signed `send` (W1). AVM alone checks its value, FUEL, callback and other native charges. The wallet must not duplicate that check. A native execution refusal commits no wallet business state or outbound intent; native charges, status and ingress replay follow AVM. When AVM consumes the ingress nonce, a new attempt requires a new signed send. (Owner decision 2026-12-12.)
- **W6.** Accepts the answer to the wallet's deployment order only from the Nitro verifier contract, which checked
  it, so the wallet checks no signature itself; the seller wallet applies it when the answer arrives (scenario
  4.10). `deploy.order.success` and `deploy.order.failure` (#33), with the fields of V12, only from the Nitro verifier
   contract's K1 address (G9), else unauthorized. W1 retains at most one unresolved ordinary deployment purchase, keyed by its original ingress nonce and full module Order destination. Given the authenticated operator from #33, derive K1.order_of(operator) and compare with that destination; do not try to invert the address. R2 returns the assigned nonzero order number as exactly u64le[8] successful native callback body on that original W1 nonce. Verify callback sender equals original Order address, original handler and exact body. Clear only on proved refusal/non-execution or matching W6 success. V12 forwards W4's actual authenticated operator in #33. W6 matches (operator, order) to the R2 success callback and actual original wallet; either may arrive first. Before the R2 callback retain at most one early successful answer from the matching authenticated operator (the largest order number for that operator and actual wallet; R2 counters strictly increase, only one ordinary purchase outstanding). Do not replace the machine until the callback joins the exact number. Ignore early failures for machine state; a later R2 callback that does not match an early success discards that unmatched candidate. On actual successful R2 callback reconcile exact order, then apply matching success once; unmatched answers cannot change state. Retain the last accepted nonzero deployment identity (operator, order), signed TDC1 provider and machine_id_sha256, deployed_at, hardware and epoch from the already verified answer. Ignore delayed older paid answers. A failed deployment attempt leaves the paid order pending. An order=0 success may update hardware/epoch only for the same original operator and uniquely identified provider and machine_id_sha256 from its signed TDC1, preserving the original paid order; the hardware itself may change. Require a strictly later signed deployed_at and nondecreasing nitro_epoch compared to the last accepted certificate for that resource. Exact replay changes nothing; an ambiguous lineage or conflicting equal-time certificate leaves the machine unchanged. No extra fields in #33 beyond its existing verified signed answer. No new ordinary purchase while original unresolved; parallel machines use distinct wallets. Historical queued purchases must resolve under their old schema before compatible transition. No new registry. Emit existing tee.machine fields; seller client uses matching authenticated deploy.success.
  `deploy.order.success`
  ends the order; `deploy.order.failure` reports one failed attempt of an order that stays open (D4).
  Ordinary miner W6 authority and the actual R2 callback join above are unchanged. A daughter uses the native finalized Nitro `deploy.result`/`deploy.daughter.rechecked` authority joined to original paid R2, K3 and R7 under G §3 and V12; its existing wallet notification need not establish W6 machine state or emit tee.machine.
- **W7.** Authenticate paid{model_hash,totals} (#16) from the exact canonical Stream DApp as before, totals.amount positive. The seller wallet forwards the work with fixed BOOSTS_ROOT_FUNDING = 0.03 SHELL and funds accrued Boosts rent from its own balance under B §5. Rent accompanies the first actual Boosts message of the operation: an already-required counts notification, otherwise the paid or owner command itself. Do not send a separate rent-only receive or fund an advance storage window or per-portion deposit. Advance the rent clock only when the wallet commits that funded actual message; a sale or invoice that sends no Boosts message does not advance it. Native refusal keeps actual rent already collected paid and returns the rest under G6; do not add a rent receipt or rollback protocol. If known unable to fund a work delivery, emit tee.wallet.boosts_dropped; no new work queue or retry on an unknown delivery. The same wallet receives authenticated Book eligibility interval notices under B §2 and forwards earned intervals once with the existing Boosts counts path.

### 5.8 Seller program (runs in the miner's TEE)

The seller program in the miner's TEE implements these rules; they act in scenarios 4.2 to 4.8.

- **What it is:** The seller's program that trades the miner's tokens.
- **Where it runs:** In the miner's TEE, in the same release as the miner.
- **What it reads:** The events `tee.release.admitted`, `tee.release.retiring`, `tee.challenge`, `tee.verify.result`, `tee.verified`, `tee.registration`, `tee.machine`, `tee.wallet.sent` (P19), `tee.call.failed` (P19), `tee.book.created`, `tee.offer.stored`, `tee.offer.deleted`, `tee.stream.deployed`, `tee.stream.handover`, `tee.stream.funded`, `tee.stream.failed`, `tee.request.closed`, `tee.stream.closing`, `tee.stream.ended`, `tee.params.market` and K4 successful selections with authenticated policy openings (P17; historical `tee.policy` only for old releases), and the miner's status and receipts.
- **What it sends:** Through the seller wallet: `challenge`, `verify`, `handover`, `sell`, `withdraw`, `invoice`, `refusal`, `close` and, to a book, `receive` (P7); to the miner: `POST /v1/attest`, `POST /v1/offer`, `POST /v1/handover`, `POST /v1/infer`, `PUT`/`GET /v1/tool/state` and `PUT /v1/tool/admitted`; to buyers: the answer.
- **In which scenarios it acts:** 4.2 to 4.8.

Rules:

It reaches the chain only through the seller wallet (#18)
and by reading the blockchain over TLS: the contracts' events from a Block Manager of the network (3.1) and the
account check of P7 through a network node that the AVM SDK selects (introduction). A failed read of its event view, or of the chain at its start, is repeated after a pause of 1 s, and each further failed read in a row makes the pause 1 s longer, until the lag of its view (P10) passes the bound at which it sends no `sell` (P8); from then on the pause keeps that length. A successful read ends the pauses.

- **P1.** Prepares the keys the miner publishes, so buyers can verify the seller's TLS and wallet; the seller program applies it at start, before scenario 4.2. Start: first read the restored `wallet` tool data (T §6.1); if restored, derive its canonical wallet address and recover its actual live offers, pending deployments and open deals from authenticated native indexed events and current state (P3), including removed models, before the first `PUT /v1/tool/admitted` (P17). On a genuinely fresh start without a restored slot the existing `503 not_ready` behavior applies: send the first admitted body, then read the wallet when provisioned. An unavailable or unknown read is not proof of no restored keys or no obligations; do not advance a destruction mark on that basis; a key predates a critical change when the `issued_at` of its first `tee.registration` does, and a key without a known registration predates every change; this body has the latest `critical_at` that the key of no open deal and of no offer of the wallet predates (P17); create the TLS key at the first start, keep it in its own state (T §10.12), and publish `PUT /v1/tool/keys/tls_spki_sha256`; wait for
  `wallet` (the seller wallet key) and publish `PUT /v1/tool/keys/wallet_ed25519`. `wallet` is the seller's
  tool data `seller/wallet`: the key of the network's standard wallet in that wallet's own standard format. The
   Inference endpoint and model data come from the core's authenticated owner credential scope and actual verified TLS discovery/qualification (T §4/11.3), never Parameters or test profiles.
- **P2.** Config is the authenticated seller JSON object:
   {"address":"<host>:8701","collateral":<V10 object>,"models":{"<canonical model>":{"<canonical HTTPS endpoint>":{"prices":[input,cached,output],"deals":n,"context_length":null}}}} or the same object with cache_key (hex32) instead of collateral. For ordinary SNP/TDX V5 select either the configured cache_key when supplied or the raw collateral; raw collateral may coexist with cache_key only to supply the original public local handoff appraisal opening (T §6.2/10.13/17; full encoded evidence envelope allowance, unchanged seal bound). Nitro uses the V10 empty collateral. The operator chooses raw or cached on-chain input according to V5 and native limits; provide the raw public opening for local handoff as above.
  `address` is private, ASCII `<host>:8701` of at most 283 bytes, so that its handover event fits the AVM event limit (S9), where `<host>` is not empty, has no whitespace,
  control byte, `/`, `?`, `#` or `@`, and has a `:` only as an IPv6 address in brackets; it is never part of an offer or a public endpoint field. The miner encrypts it for each buyer (T §10.11). For each canonical model, its entry maps canonical HTTPS endpoints (T §4) to pair settings. context_length is null (derive from actual authenticated provider metadata) or a positive u32 offered limit, not exceeding a known actual provider limit. Missing provider context metadata with no supplied bound withholds offers; never invent it.
   Each pair's prices are u64 SHELL base units per million tokens, cached <= input; seller chooses any such triple, including zero. No protocol price floor/ceiling beyond numeric range; B §3's 150% historical benchmark affects only Boosts. External clients may suggest prices from actual provider metadata, seller-entered cost and margin; no mandatory default price algorithm, FX oracle, tariff or automatic price change. 
     Seller uses configured prices. Each pair's deals:u32 is the owner's requested maximum concurrent sale slots, not a guaranteed capacity; one funded slot reserves one deal's concurrent inference request. Extra requests use only unpromised resources. Zero or omission means no new sale. The measured seller allocates at most the requested value subject to qualified C_local and provider/shared quotas, P8, choosing a simple local order. Reduce/withdraw excess standing slots and reconcile originals, preserve paid obligations. Existing status reports actually applied config_seq, requested, reserved, offered and active counts and limits. Use one deterministic P2 validator in core and seller: exact schema/types, canonical URLs, model ASCII widths, address, price/width and collateral shape. Syntactically valid configured endpoints/models may wait for a usable credential, verified discovery and qualification; no global membership decision. Refusal leaves prior accepted bytes, address and sequence unchanged; an accepted configuration is sealed before applying. A credential/route invalidation stops affected new work without rewriting accepted config or changing original deal terms. Only existing endpoint/model selection, prices, deals and optional context bound; no separate capacity API or registry. The miner refuses malformed replacement with
  `400 malformed` (T §9.4), so the previous accepted `config`, address and sequence stay on both sides. The seller sends `config` through the operator API, `POST /v1/secrets` with `kind = tool_data` and target
  `seller/config`, encrypted to the miner and signed with the operator key (T §9.4); the seller program reads it with
  `GET /v1/tool/data/config` (T §10.4). An accepted new `config` replaces the previous one; after the seller actually applies its sequence, when it changes `address`, the seller program sends a new handover to each deal it handed over that is not closing (P16), so an address change closes no deal. The seller sees the accepted prices in its
   tee.offer.stored events. The seller's client obtains the machine address from Nitro deploy.success (V10/V12), or the VLEK provider API. It obtains original public collateral for the fresh report from AMD KDS or Intel PCS in V10 form, using the report's actual VCEK/VLEK or PCK chain and authenticated vendor roots. Supply the original collateral in config if the V5 call fits and is funded; otherwise or for reuse, submit V4 through the seller wallet (W1), read its tee.collateral for the exact caller/key/expiry and supply that key. On definitive lasting refusal retry only after the relevant input, policy, capacity or funding changes. On transient refusal use the ordinary P19 retry. Refresh original collateral or cache using the existing P5 registration renewal at halfway through the actual issued term; at renewal require material valid for the fresh V5 report, obtain fresh vendor material if the old earliest authenticated validity endpoint would shorten the next V6 term after applying the recorded release retirement cutoff, if unknown/unusable, or on applicable policy change. If a known validity cutoff is already reached, withhold new authority until refreshed. No new timer. The seller program does not fetch vendor collateral itself.
- **P3.** Lets a restarted seller program continue its deals with the same keys, and keeps it from serving deals
  made with keys it no longer has; the seller program applies it at every start. With the acknowledged sealed state restored
  (T §6.1, §10.12) the keys and valid registration are the same: the seller restores acknowledged protected originals and reads its
  offers and open deals from authenticated chain inputs (P8, P10). Discover Books for known models by K1 and for the wallet's current and historical offers and streams through the existing Block Manager indexed native `tee.book.created`, `tee.offer.stored`, `tee.offer.deleted`, `tee.stream.deployed`, `tee.stream.ended` events with supported filters and pagination. Check actual event source, canonical Book identity and authenticated current state, including Stream accounts. Reconcile all outstanding obligations including removed models before a destruction-critical admitted message. No new registry, AVM account enumeration, custom index/service or raw block scan. Then resume each deal only within funds reconciled under P10/P18, and
  reconciles exact original unsent/submitted certificates under P19 before any new send. A critical change ends the deals
  of the old keys before new keys come (P17). Only when the keys are lost (a lost disk, a dead machine, a TDX
  miner that stopped without an announced upgrade), the seller program starts with new keys and closes at its
  start each open deal of its wallet whose `miner_pubkey` is not its `sign` with `reason = key_change` (S5); each
   settles the original buyer and seller entitlements under S5/S9. Withdraw each offer absent from the current locally authorized endpoint/credential, discovered/qualified models or configured prices. Continue existing deal settlement at frozen terms. Do not hand over or send new private requests for a removed or unqualified route, or an unavailable credential; close affected deals without erasing original unsent certificates/evidence.

  A TDX miner cannot pass its keys (T §6.1, §6.2): from the
  `tee.release.retiring` event of its miner's release (K3) the seller program ends the deals of its keys as P17
  does for a critical change, so that each has its `tee.stream.ended` event before that event's `retire_at`, and
  then moves to the new release.
- **P4.** Registers the miner in the seller wallet; the seller program applies it after start and after a `tee.machine` event of its wallet that names its hardware, unless its registration used the same hardware and `nitro_epoch` (scenario 4.2). Its registration used the hardware and `nitro_epoch` of the newest `tee.machine` of its wallet before its `tee.registration`, in the wallet's event order, when that names its hardware by the `tee.verified` events that it read before that `tee.registration`, else those that it used before. Register (4.2): `challenge` (#3); read the nonce from `tee.challenge`; `POST /v1/attest {nonce}`; `verify` (#5)
  with the configured V10 collateral or valid `cache_key` and the owner binding from `GET /v1/status`; all through the seller wallet, with the ingress nonce from the
  time in milliseconds (W1). Its hardware is the hash (T §22) of the `hw_identity` in the latest `tee.verified` event with its `miner_pubkey`
  from its platform's verifier contract (V5), not a submitted claim. The outcome is the verifier contract's `tee.verify.result` event (did
  the report pass?) and the wallet's `tee.registration` event (was it stored?): a registration whose
  `issued_at` is at or after the challenge means success.
- **P5.** Renews the registration before it expires, so the seller never stops selling; the seller program applies it while it runs (scenario 4.2). Renew with the same calls halfway between `issued_at` and
   expires_at, using original valid collateral or a valid cache entry under V5, refreshing only as needed.
- **P6.** Stops an unregistered seller from trading; the seller program applies it to every offer, request and invoice (scenarios 4.3 to 4.5). Without a valid registration: no offers, no admitted requests, no invoices.
- **P7.** For any selected usable model compute K1 Book address (flags=0). Read the exact native account. If the original funding or deploy has no definitive native outcome, await it before any dependent action or new submission. For an absent account use the fixed START_BOOK attachment for the selected profile and deploy through the existing seller key. For a funded Uninit account reuse the actual prefund and supply only a shortfall to the selected fixed opening funding if needed. For an active account validate its canonical Init. Sell only after the actual canonical Init is verified. No START_BOOK contingency, membership funding or listing query. A valid B13 numeric snapshot, not an approval event, is required for sell.


- **P8.** One measured market seller per CVM, one active registered trading wallet; no arbitrary cap on number of compatible endpoints or models. Require successful P13 synchronization and view lag at most current market.closing_s minus T §17 inference limit and G5 delivery margin (checked arithmetic); otherwise publish/renew no offer. Offer identity is (wallet, provider, model book). For a configured pair with a valid registration, actual authenticated endpoint grant, verified TLS discovery, usable credential, recent successful qualification (§10.9 T), sufficient native funds and P13 freshness, publish only capacity actually reserved for it. Never authorize a model solely because its API lists it. A ready miner with free slots must start selling. With an accepted config, a valid registration and a usable endpoint it starts qualification of each configured model without further operator action. An old deal or an unresolved deal, endpoint or model never blocks other models. While a configured model is not for sale, `/v1/status` names the reason (T §§9.1, 10.9).
   Capacity: independently bound the whole physical CVM by T §10.6/§18.8's actual resource-qualified C_local (CPU, RAM, network, connections, pending state and all co-resident work), never by 256/vCPU alone. Allocate all pair/Book reservations from that one common local pool, subject also to each qualified provider/profile/shared quota. Sum of funded standing, unresolved sell, pending deploy and live deal reservations across every pair <= C_local; each provider/shared quota also bounds its own sum. Qualification probes and extra running work consume only actually unpromised local resources. Count each distinct reservation exactly once: funded standing order slots, unconfirmed new sell slots, slots consumed by a pending deploy, live deals; a running request within its reserved deal does not count again. Additional parallel requests inside a deal may use only independently unpromised slots, subject to actual quotas. Do not reuse a single free slot in two different Books. Before increasing a provider's or the aggregate CVM's sellable cap, apply the actual local full-stack qualification and bounded concurrent probes under T §§10.6,10.9,18.8; the existing smaller provider limit must not prevent those non-billable probes from testing a higher safe level. Keep ordinary admissions and offers at the old limit until qualified. Test actual proposed concurrent usage and take account of authenticated RPM/TPM, remaining budget/limits, failure/429 and shared account quota where known. Static max_concurrent and a single passing probe are not proofs of upstream capacity. Multiple keys are not automatically independent quota pools. Known shared capacity is allocated once; generic APIs do not prove exclusivity across independent wallets/CVMs, so do not claim global anti-Sybil or additional verified capacity from keys alone. Do not introduce a global quota registry or external oracle. Unknown capacity is conservatively limited to what is actually demonstrated; stop new offers/admissions on exhausted/invalid quota, and only requalify after evidence of recovery.
   Seller chooses per-pair cap deals under P2, then allocates no more than both it and remaining aggregate qualified capacity. Reserve each new slot before signing or sending sell. Overlapping signed versions must not shorten the B1 replay horizon; use withdrawal and reconciliation for an earlier eligibility cutoff. G10 signs add_slots, slot_backing and exact expiry, plus optional earned interval opening under B §2. B1/B2/B5 consume a whole frozen allotment once per accepted order. A renewal (add_slots=0) cannot increase remaining authorized slots; a new sell can add only newly reserved slots; changing the unit or reducing capacity requires withdrawing the old offer and reconciling its original outcomes before reuse. No increase from lower native costs. Retain reservations for unresolved sell, withdraw, and all old orders until authenticated Book execution/outcome proves the slot no longer orderable and any consumed slot is accounted for. Transfer one funded slot to pending deploy at B5, pending to live on actual init, release on proved failure, or once its authenticated `tee.stream.closing` or terminal close is seen and no admitted request of it runs; do not release at a mere local intent or an event cursor/expiry without reconciled Book orders through expiry. On restart recover all existing/outstanding offers/deploys/deals from authenticated state/events and original sends before new capacity. If capacity falls below already committed amount, withdraw affected offers, do not add and refuse excess new work under actual limits; preserve accepted settlement and release reservations as outcomes resolve.
   Refresh credentials and provider discovery, qualification, quota and registration on relevant changes, real failures and before signed expiry, reusing normal probes/requests. Renew at half lifetime, or earlier at a known readiness/market/registration boundary; a renewal needs a probe only when the pair has served no paid request within the last offer lifetime; withdrawal when eligibility lost. For Boosts, piggyback only a completed verified availability interval of the original offer on its ordinary signed renewal under B §2; no separate readiness provider. An owner-defined cap or apparent number of configured models alone earns nothing. Apply authenticated current provider endpoint/mapping and never send a prompt or secret to a removed/unqualified route. Existing deal prices and native payment obligations do not change. At capacity loss, keep serving only within actual qualified resources and close/withdraw affected deals/offers as appropriate. One slot that can serve model A or B may be assigned to either, not simultaneously sold as two slots. P10 admission rechecks actual available resources; the implementation chooses simple allocation order, no new global optimizer.
- **P9.** Fixes how buyers reach the seller and bounds every connection; the seller program applies it to every incoming request (scenario 4.4). Buyer endpoint: HTTP/1.1 over TLS 1.3 with the attested TLS key, TCP port 8701, one
  request at a time per connection; the seller closes a connection when no longer useful, and no later than the existing 10 s idle limit. Keep-alive is only an optimization; reconnect uses the existing deal authorization, protected operations requalify their actual new TLS connection under X6. Count all accepted buyer sockets before handshake through actual close under T §10.6. A request head ends within 30 s of its first byte. A `400` or `413` answer closes the connection. The TLS handshake, request head and request body have the operator API
  bounds of T §17; the streamed response follows the 600 s request limit of T §17. After a failed accept that concerns only that connection, the next accept follows at once; after one for want of a descriptor, buffer or memory, it follows the end of an open connection.
  Headers `Tee-Deal: <stream address, 128 lowercase hex digits>`, `Tee-Request: <n, decimal>` and
  `Tee-Sig: <sig, 128 lowercase hex digits>`.
- **P10.** Admits an inference request at once, from the seller program's own state, so no request waits for the chain, and only for a covered request of a valid deal of this seller and the buyer who ordered it; the seller program applies it to every incoming request (scenarios 4.4 and 4.8). The seller program follows in the background
  the events of the books of its models and of its deals: each `tee.stream.deployed` event with its seller wallet,
  the `tee.request.closed` events of those deals, and the `tee.stream.funded`, `tee.stream.closing` and
  `tee.stream.failed` events of each such deal. A deal whose stream has a `tee.stream.failed` event was not created
  (B5): it ends for the slot count of P8 and is never served. It counts a deal only once it has read the deal's
  `tee.stream.deployed` event, and the money of a `tee.stream.funded` event only once it has read that event (3.1),
  in the background; a deal it reads on the request path is read within the same bound. Its view's lag is measured on the guest kernel's monotonic clock since the last read of its event view that brought a block newer than every block of the view's earlier reads. A deal whose endpoint it has handed over is served without a pause while the lag is at most that deal's
  closing time less the inference request limit of T §17 and the delivery margin of G5 (300 s at the starting
  values): a closing event it cannot see within that time still leaves each invoice time to arrive before
  `ends_at`. Further behind, it admits no request of that deal (`503`). While the miner refuses its state with `413 too_large` (T §15), it admits no new request of any deal (`503 not_ready`). An event that does not have the form its rule fixes is skipped, and the other events read with it are applied. For a deal it does not know, the seller program reads that deal's `tee.stream.deployed` or `tee.stream.extended` event once, and opens the latter
  with one read of its Stream account (GOSH Sandbox Extensions X11.1), within the request-head bound of P9, and at
  most one such lookup at a time per connection; these are the only chain reads on a request path. A deal read on the request path changes no funds count and does not advance the event view. It admits request
  `n` of the deal in `Tee-Deal` when: the deal has a `tee.stream.deployed` event in this model's book with this
  seller's wallet and the model is in the profile named by the terms' provider id (P3), else `401`; it has a `tee.stream.handover` event, which the seller program reads once in the same
  way for a deal whose handover it does not see yet, and no `tee.stream.closing` event, and `n >= 1` has not been admitted in this
  deal before, is more than the highest admitted number less 1,024 and less than 1,024 above the lowest admitted number that is running or
  whose certificate is not on chain yet (S1), else `410 closed`; the signature is G2 under the deal's `buyer_pubkey`, else `401`; if the body
  sets `max_tokens`, it is at most the deal's `context_length` (the pair's value at the order, which a later
  change of the parameters contract does not touch, S1), else `413`; the deal's free money covers the request's cost (G8), with the
  reserve of the body's `max_tokens` (G3), else `402 not_covered` without a certificate. Before admission require its P8 reserved concurrent slot or a genuinely unpromised free slot for additional parallel requests within the same deal; atomically reserve actual CVM local resources and provider/global quota (T §10.6). Before consuming n reserve the required seller terminal-record space (including protected-state space for a sealing miner) and provisionally claim the original n, slot and financial exposure against concurrent requests. If terminal retention is unavailable, refuse before admission with receipt-free `503 not_ready` (T §10.6 step 2); on that definitive pre-admission outcome release the provisional claim and do not consume n. A missing reply or unknown outcome is not such evidence. Once terminal retention is reserved, execution-slot exhaustion follows the existing certified busy rule; never overcommit buffers or steal other deals' reservations. On admission record n as used and count the request's cost against the free
  money until the business reservation reaches a terminal outcome under P18.
  Proof of non-execution/refusal of one W1 attempt resolves only that attempt's native exposure under P18, never a still-payable original certificate. The seller program owns its admission count. For a sealing miner, before emitting any invoice/refusal persist the exact original certificate, n, exposure and signed W1 identity in its existing protected seller state (T §10.12/P19); if that state write fails, retain the receipt and withhold the native send until it fits. On recovery reconcile those recorded originals against the actual authenticated event-linked W1 input and native outcome. A nonsealing restart has a fresh miner key and cannot admit old-key deals; their outstanding settlement is still governed by the original native obligations. Never treat a missing unsent certificate as non-execution. On restart reconstruct admissions and actual original native outcomes under P18/P19; retain unresolved original obligations under P18. If full authenticated reconstruction is unavailable, admit no new requests against the affected unresolved funds; no duplicate invoice on silence. `402 not_covered` is not a failure and not a move
  (C1, C4).
- **P11.** Passes the admitted request to the miner unchanged; the seller program applies it after P10 passes (scenarios 4.4 and 4.8). Call `POST /v1/infer` (T §10.6) with the profile whose provider id the deal's terms name (S1), the canonical `model`, `stream` as the request body sets it (always `true` from the buyer client, C0) and `context` (G1, for this stream and `n`); forward the bytes unchanged; keep the receipt in memory with the certificate it sends for the request (P12) until its stream records that certificate or ends (P3).
- **P12.** Sends the right certificate for each request, so the seller is paid and the request's result is published at once; the seller program applies it when the miner finishes (scenarios 4.4, 4.5 and 4.8). A status 1 or 6 certificate is sent as `invoice` (#13) for request `n`, also after a buyer
  disconnection or move (G7). A status 3, 4 or 5 certificate is sent as `refusal` (#14) for request `n`, so the
  request is finished at once and its cost returns to the deal's free money (G8). Invoices and refusals are sent
  after the answer, never inside it.
- **P13.** Keeps the guest clock on the chain's time, so that neither the seller program nor the miner acts with a wrong clock and a short chain outage stops nothing; the seller program applies it at every chain read. At each chain read the seller program sets the guest clock to the time of the read's newest block, in milliseconds, if it has not set the guest clock before or if that block is later than the guest clock; once set, the guest clock is never set back. Between reads it runs on, also through a chain outage, and no other program of the image sets it. The seller program sends nothing to the chain before its first setting succeeds, and it admits no request (`503 not_ready`) before then and after a failed setting until the next one succeeds.
- **P14.** Lists the answers buyers get, so a buyer client knows when to move (C4); the seller program applies it to every request (scenarios 4.4 to 4.6 and 4.8). Answers: `400` malformed, `401` bad signature or unknown deal, `402 not_covered` when the deal's free
  money does not cover the request, `413` larger than the deal admits, `429` busy, `410 closed` for a used
  request number or a closing deal, `503` clock, registration, event view, state store or terminal-record retention not ready (receipt-free before admission). These answers of the seller
  program carry the error body of T §8.2 with the codes of §3.2: `malformed`, `bad_signature`, `unknown_deal`,
  `not_covered`, `too_large`, `busy`, `closed` and `not_ready`. The
  miner's own error answers (§3.2), such as
  `422`, `502` and `504`, go to the buyer unchanged. Refusal and busy
  answers of an admitted attempt carry their TMU3 certificate (status 3, 4 or 5); the pre-admission receipt-free 503 does not.
- **P15.** Ends the seller's abandoned deals, so open deals of buyers that left do not keep their money; the seller program applies it while it runs (scenario 4.7). The seller program sends `close` (#17) with `reason = 0` through the seller wallet for a deal of its own once
  the newest block it has read is later than the deal's last funding, invoice or refusal by the deal's `stream_idle_s` (its `tee.stream.deployed` event), and sends the second `close` once the
  newest block it has read is later than the deal's `ends_at` (S5). It judges these times by the chain's blocks, not by
  the guest clock, so a guest clock ahead of the chain never sends a `close` that the stream contract refuses.

- **P16.** Gives a buyer the seller endpoint only after its deal exists, as a fact signed in the TEE.
  For each `tee.stream.deployed` event of its seller wallet whose deal exists (B5) and whose (model, provider id) is currently authorized by the exact local endpoint grant, discovered and qualified under P3/P8, also one that is closing already, ask `POST /v1/handover` (T §10.11) with the stream
  address and its `buyer_box_pubkey`, then send the returned `handover{enc, ciphertext, miner_sig}` (#35)
  through the seller wallet to that stream contract, so original unused seller backing returns under S9. When a new `config` changes `address` (P2), and at each start of the seller program with the same `sign`,
  do the same once for each deal handed over earlier that is not closing: the miner
  encrypts only the accepted address for the seller's actually applied config_seq (T §10.11), and the new `handover` pays nothing back. A deal is handed over once the wallet
  accepted its `handover` call or the seller program read its `tee.stream.handover` event. The seller wallet pays the gas; no address is published.
- **P17.** Maintain the admitted release view and current applicable K4 policy notices from authenticated chain inputs under P13. At startup, each relevant admission/retirement/selection and effective cutoff, send T §10.13 the release IDs, measurement hashes, observed retire_at, actual current transfer_critical_at, destruction critical_at, exact applicable policy selection, authenticated chain_time and exclusive valid_until (earliest known upcoming applicable K3/K4 cutoff, null when none), per T §10.13. At each existing ordinary successful P13 chain observation refresh the installed decision (even if unchanged) while handoff requires authority; the core may wait for the next such observation before export/commit. On failed read/synchronization or unresolved selection clear transfer authority through the same §10.13 socket without changing stored destruction marks. No invented freshness duration. Do this before owner binding and only with a valid P13 clock. Reconcile own actual release identity and every peer under K3; install the current view before export/import, withdraw permission on failed/expired view or a known boundary. Effective transfer policy and observed retirement are never deferred. On a new effective critical change stop new offers/requests under the affected key, withdraw, close affected deals with key_change, finish already admitted work and send certificates. Defer only destruction critical_at until the existing deals have ended and withdrawals have their wallet outcome; then apply the new mark, register new keys and reconcile old offers/deals (P1/P3). A newly observed affected old-key deal is closed separately. Advance notice permits earlier drain. No handoff of retired or policy-incompatible authority during drain. Consume successful K4 selections and their authenticated opening, plus original historical notices, rather than requiring a second governance transaction.
- **P18.** Core owns actual physical CVM resource admission, shared slots and receipt retention (T §10.6/10.7); seller owns n, P8 offer/deal capacity and P10 financial exposure. Actual co-resident miner/seller/other tools, probes and background I/O share the same finite guest resource budget; no per-provider or per-model independent claim on the same local resource. Release actual request slot at completion, financial business exposure only on terminal tee.request.closed, proved Stream termination or definitive no-certificate outcome; native attempt non-execution releases only that attempt's exposure while the certificate remains payable, and offer/deal reservation only at its P8 release. Persist certificates as P11/P12. Wallet sends preserve nonce order. No unrelated provider, TLS or chain I/O blocks other deals; no mandated worker/lock layout.
- **P19.** Read the relevant authenticated finalized account state/business event or specified native callback, decide, submit through the existing SDK, then observe the business fact needed for the next dependent decision. No generic final transaction-status or fee-attribution interface is required. Retain the original signed operation identity only where necessary to associate a genuine unresolved business action or recover it after restart; use the existing native history and event reader. For invoices/refusals retain the actual certificate until its terminal business outcome under P3/P10; the native ingress nonce and original request n identify the execution. A non-final transaction is awaited, not classified by an HTTP result, missing event, timer, expiry or method-only heuristic. Do not create a new send with a new identity while its prerequisite native outcome is unknown. A definitive native rejection is a fact: reread current registration, offer, deal and balance and make the next authorized business decision; for no_challenge or expired_evidence obtain the required new challenge, for not_active obtain current registration, for full/frozen/not_covered wait for actual state/funding change. A malformed, unauthorized, bad_cert, bad_handover or other genuine defect is reported, not blindly retried. Preserve independent operations and actual business dependencies; do not serialize unrelated transfers to match acknowledgments. No per-block retry schedule, guessed fee, or second transaction state machine. External W1 and subsequent internal delivery are distinct native results; use the actual required result, not a fabricated success or failure.

### 5.9 Buyer client

The buyer client implements these rules; they act in scenarios 4.4 to 4.9.

- **What it is:** The buyer's program that turns the API calls of each session into the requests of one deal.
- **Where it runs:** On the buyer's side, next to the buyer's application.
- **What it reads:** The events `tee.offer.stored`, `tee.offer.deleted`, `tee.stream.deployed`, `tee.stream.handover`, `tee.stream.funded`, `tee.stream.failed`, `tee.stream.reclaimed`, `tee.stream.closing`, `tee.request.closed`, `tee.stream.ended`, `tee.registration`, `tee.params.tuning`, `tee.params.market`, and its buyer wallet's `tee.call.failed` (G11).
- **What it sends:** Through the buyer wallet, always in the background: `order`, `next`, `refusal`, `close` and `reclaim`; to the seller program: the inference request over TLS; to the application: the answer.
- **In which scenarios it acts:** 4.4 to 4.9.

Rules:

**Backend implementation stage.** Exercise C0–C11 with the existing Rust test buyer, including the native inference path in Sandbox. The reusable production buyer library/SDK and application-facing router are a subsequent stage after the entire market, Miner and Sandbox backend has been implemented and tested.

- **C0.** Lets an application use the market through the standard chat API; the buyer client applies it to every call (scenarios 4.4 and 4.8). The buyer client serves the OpenAI Chat Completions API (`POST /v1/chat/completions`) to
  the buyer's application. Every call is one inference request. The calls of one session (C7) are the
  requests of one deal with one seller. `model` names the canonical model; compute its spot order book with that model and flags=0 (K1), and use only the authenticated canonical Book. The body
  goes to the seller unchanged, except `stream`: the buyer client always sends `"stream": true`, so every answer
  has a first token and the first-token wait of C4 holds for every call. When the application asked for streaming,
  the stream comes back to the application unchanged; when it did not, the buyer client collects the stream and
  returns one Chat Completions JSON answer to the application. A terminal stream error then goes to the application
  as an error answer: the error object of that event as the body, with the HTTP status of the certificate's `code`.

It reaches the chain through the buyer wallet (#18) and by reading the blockchain. Offer choice (C1) is a buyer-client rule: the book accepts an order for an unexpired offer identified by seller wallet
and provider id, subject to B4.

- **C1.** Chooses one offer for a new session as a router does: mostly by price, preferring reliable offers and pausing failing ones; the buyer client applies it before every `order` (scenarios 4.4 and 4.6). The current offer for each (seller wallet, provider id) in the book is its latest `tee.offer.stored` unless a `tee.offer.deleted` with the same seller wallet, provider id and `signed_at` deleted it. From the unexpired verified offers in the model's canonical Book that match the buyer's endpoint/model filters:
  1. History. Read the book's `tee.request.closed` events of the last `RANK_WINDOW` (the current value of the
     parameters contract, N2) in the background. The choice never waits for them. Assign each result to its
     offer by matching the event's `stream` to that stream's `tee.stream.deployed` event in the same book and
     taking the seller wallet and provider id from the deal's terms (B5, S1). A failure is one of the list of §2 ("failure"); a `code` in neither of its lists is not
     a failure. Every result comes from the certificate that the seller's TEE signed, so the seller cannot change
     it: status 5 is a failure; at status 4 the certificate's `code` decides by that list; status 1, 3 and 6 are
     not failures. Of the seller program's own answers (P14), which carry no certificate, only `503` is a failure;
     `401` and `402 not_covered` go to the application, and on `410 closed` the deal is closed, so the call
     starts a new deal (C7) and no failure is counted. The buyer client adds the failures it saw itself in the last
     `RANK_WINDOW` to the offer it was using, for example when it could not reach the seller's endpoint. Each
     `tee.stream.ended` event with `handover = false` in the last `RANK_WINDOW` (S5) counts as one failure for
     the offer identified by the same stream match. The window applies to the result or end event, even if its
     deal was deployed earlier. A void handover (T §10.11)
     is the buyer's own error, not a failure.
  2. Rank. An offer's rank is its uptime over the last `RANK_WINDOW`: the share of requests of its deals that did
     not fail. An offer without history counts as the median rank of the model's other offers. Note for the
     owner: a seller can buy from its own offer to raise that offer's rank, as it can for its paid work (M4).
     Its successful requests dilute the failures of that offer and cost it only the fees, the commission and
     the cost of that offer's provider.
  3. Pause. An offer whose failures over the last `RANK_WINDOW` are far worse than those of the model's other offers
     (`PAUSE_THRESHOLD`) gets no new sessions until it recovers, except a small share (`RECOVERY_SHARE`) kept
     for every offer, so its recovery can be seen. Both values are the current ones of the parameters contract
     (N2). If that pauses every offer, use them all.
   4. Compute each eligible candidate's G3 reserve using its three prices and the smallest context_length among the eligible candidates. This common-context reserve is its comparison price; do not compare reserves at different individual context lengths.
   5. Default choice: if any eligible candidate has zero price, restrict to zero-price candidates and choose highest rank, with private random tie break. Otherwise draw one candidate (not a distinct price) with weight 1/price², take its price, then choose highest rank among candidates at that price, with private random tie break.
  6. The buyer may instead set the buyer client to sort offers: by price (lowest first), by speed (highest median
     `1000 × output / generation_ms`) or by latency (lowest median `first_token_ms`), both medians over the
     offer's own status 1 and 6 events of the last `RANK_WINDOW` (item 1), a speed only at a
     `generation_ms` above 0 (T §12.3). Offers without the relevant median come last. On an equal
     value the offer with the higher rank comes first, and the client takes the first offer of that order. Among offers
     equal in both, it chooses one at random, as in step 5.

  Use only unexpired funded offers of the exact canonical Book with valid W3 and G10 v3 signature. Open the full canonical endpoint from the actual Book state or authenticated original linked sell; verify the raw endpoint digest and all exact signed fields, remaining funded slots and expiry. The buyer independently chooses permitted/excluded endpoints or exact DNS origins (parse the URL, compare exact host/port, not substring, suffix or display brand), model, price, rank and context_length. Apply the buyer's filter before ranking/selection including zero-price, all-paused and recovery choices; no fallback to excluded endpoints. No global provider or pair catalogue. Optional provider metadata may be supplied by buyer-local sources as informational data, not a market authorization. A TEE-only choice additionally requires X6 evidence and live qualification; plain TLS is not a protected claim. The actual endpoint is displayed without its compact native hash. Existing deal must retain that exact endpoint; reselect/order rather than substitute it. An application may read the authenticated orderable offers and explicitly select one offer with its actual identity and expected terms. Such a purchase is not subject to the automatic ranking/draw or pause preference, but is subject to the same eligible-offer, policy, canonical Book and C2/X6 verification requirements. A direct purchase does not substitute a different offer or silently accept changed prices/context.


- **C2.** Orders a deal with its first money and checks it before any prompt is sent to it; the buyer client applies it after C1 (scenarios 4.4 and 4.6). Send `order` (#11) through the buyer wallet with the selected offer's seller wallet and provider id, a fresh one-time Ed25519 `buyer_pubkey`, a fresh one-time X25519 `buyer_box_pubkey`, whose private keys it stored first (C9), and the
  offer's prices and `context_length` (B4), attaching the deal money
   sufficient to bring free money to 2 × DEAL_AHEAD G3 worst-case request principals and commissions at the current terms, plus only the distinct actual native obligations and outstanding exposure under G6/G8. No duplicate per-request rent or epoch charge. The buyer client first reads its
  `tee.stream.deployed` event, found by `buyer_pubkey` (3.1), recovering original handover_backing from authenticated successful Init or the B5 retained failed/in-flight record; verify its reconstructed K1 address; it checks the emitting book's model and the terms' seller wallet, provider digest and full canonical endpoint opened from S1, `miner_pubkey`,
  `tls_spki_sha256`, prices and `context_length` against the offer, and the seller wallet's latest `tee.registration` event (valid, with the
  offer's miner key and TLS hash). A deal that fails the check is closed (C6) and never used. Verify its `buyer_box_pubkey` against the order.
  A `tee.stream.failed` event of its book for that stream means that the deal was not created: the buyer client sends `reclaim` (C6) and chooses again (C1) without that offer (seller wallet, provider id) for the rest of the call, and no failure is counted for that offer.
  A `tee.call.failed` event of the buyer wallet for that `order` means that the book refused it (B4): the buyer client chooses again (C1) without that (seller wallet, provider id) for the rest of the call, and no failure is counted for that offer.
  The deal is ready once the buyer client has read its `tee.stream.handover` event; until then no request uses it. Verify
  `miner_sig` under the deal's `miner_pubkey` over the digest of T §10.11 and decrypt with the one-time X25519
  private key and the same HPKE suite and `info`. Accept only an ASCII `<host>:8701` endpoint.
  A deal may have more than one `tee.stream.handover` event (S9): use the newest one.
  A void handover (T §10.11) means the buyer's own key was bad: close the deal (C6) and order again with fresh keys.
  When no call of the session waits for it any more before it is ready, close the deal in the background (C6), without
  sending a prompt; the next call of the session chooses again without that offer (C1). Automatic funding uses the existing target. For a manually funded purchase, the buyer uses the exact caller-selected positive deal_money instead of the automatic target, plus only the existing separate approved tariff/native message attachments. B4's minimum and other admission rules still apply. Do not increase the caller-selected funding or authorize another funded order without an explicit purchase.
- **C3.** Sends the prompt only to the TEE seller of the deal; the buyer client applies it to every request (scenarios 4.4 and 4.8). Connect with TLS 1.3 to the deal's newest decrypted `address` (C2) (port 8701, P2), pin the leaf SPKI to the deal's `tls_spki_sha256`
  from its `tee.stream.deployed` event, checked in C2, and send
  the inference request with `Tee-Deal`, `Tee-Request` and `Tee-Sig` (G2, P9); otherwise do not send the prompt.
- **C4.** Passes errors to the application and moves to another offer at once only when the current offer cannot serve before the first token; the buyer client applies it while it waits for an answer (scenario 4.6). Before the first token, `429` or a failure (§2) moves the session. The first-token wait is T
  from opening the TLS connection to the seller or, on a connection kept from an earlier call, from sending the request (the miner counts T from sending the request to the provider, T §10.6), and
  every call has a first token (C0). A terminal stream error before the first token moves or not by the `code` of its
  certificate, like an HTTP error. Of the seller program's own answers (P14), `503` moves the session, on
  `410 closed` the call starts a new deal as a new session (C7), and `401` and `402 not_covered` go to
  the application (C1). On a move the buyer client at once chooses again (C1), excluding only the
  (seller wallet, provider id) of the offer that triggered the move. Another offer of that wallet remains eligible
  and may itself fail when tried, for example if the machine is down. The buyer client orders a deal from the new
  offer (C2), sends the same request there when the deal is ready, and closes the old deal in the background (C6).
  If no eligible offer is left, the last error goes to the application. Every other error goes to the
  application unchanged, and the deal stays open. After the first token there is never a move
  (G7). Automatic movement and reopening of a funded deal under C4/C7 are permitted for automatic selection with automatic funding only, and remain subject to G7 and X6. Direct selection reports failure without substitution. Manual funding does not authorize an automatically funded successor. Existing error delivery and C6 obligations remain applicable; a new explicit purchase is required when the selected deal cannot serve and these exceptions prevent movement.
- **C5.** Records a refusal, so its result is published and the request is finished; the buyer client applies it in the background when an error carries a certificate (scenario 4.5). A refusal or busy certificate from an error body is sent as `refusal` (#14) for its request
  `n`; nothing is paid for it.
- **C6.** Gets the buyer's money back when a deal is no longer used; the buyer client applies it in the background on a move, at the buyer's request and after the idle time (scenarios 4.6 and 4.7). The buyer client sends `close` (#17) with `reason = 0` at once when it moves the session to another offer (C4),
  when the buyer closes the session, when a deal fails the check of C2 or is left without its handover (C2), and when the deal's `stream_idle_s` has passed since its last funding, invoice or refusal. It
   sends the second close after the deal's finalized ends_at condition (S5); original buyer/seller entitlements follow the actual native balance and source allocation, without an additional receipt or fixed five-day monetary reserve, and no unconditional refund of all funds to buyer. A
  deal that anyone closed is dropped, and its session starts a new deal at its next call. After a restart the buyer
  client resumes its deals from its disk (C9) and closes every open deal of its wallet (found by `buyer_wallet` in
  `tee.stream.deployed`) whose keys it does not hold. For each `tee.stream.failed` event of such a stream without a
   `tee.stream.reclaimed` event it sends one `reclaim` (#42, B14) after authenticated failed Init, with the original counter, exact S1 opening and emitting Book model hash. Verify reconstructed K1 address and original backing/payer record. The 489-byte event alone does not carry handover_backing. Wait for the native result before a dependent action; no internal payout-counter tracking or iterative reclaim for ordinary W2 legs.
- **C7.** Maps each call to its session as a router does, so one session stays with one seller and its provider cache stays warm; the buyer client applies it to every call (scenarios 4.4 and 4.8). The session key is the application's `session_id`: the body field `session_id` or the
  header `x-session-id`. Without one, the key is the SHA-256 of the first system or
  developer message and the first non-system message of the call. One session key maps to one open deal of
  the call's model. A call whose key has no open deal starts a new deal of the model (C1, C2); otherwise it is the next
  request of that deal (C8). The production buyer SDK also accepts an explicit purchased session handle. When present it selects that session and its model/selection/funding policy, not an implicit new session. An unknown, application-closed or invalid explicit handle is refused. The existing implicit path defaults to automatic selection and automatic funding.
- **C8.** Numbers the requests of a deal itself, so no request needs an on-chain record before it runs; the buyer client applies it to every request (scenarios 4.4 and 4.8). The first request of a deal is `n = 1`, and each later request of the deal takes the next number, also
  when an earlier one failed or is still running; a number is never sent twice. The buyer client sends `n` in
  `Tee-Request` and sends the request at once (C3), without any message to the chain.
- **C9.** Keeps each deal's one-time keys and request numbers on the buyer's disk, so a restart of the buyer client resumes its sessions; the buyer client applies it to every deal (scenarios 4.4 and 4.8). Before it sends `order`,
  the buyer client writes the deal's one-time Ed25519 and X25519 private keys to its own disk, readable only by
  the buyer client; their public keys go into the order and so into the stream contract (B4, S1). With them it
  keeps the deal's stream address, its session key (C7) and the next request number: it writes `n + 1` to disk
  before it sends request `n` (C8), so no number is sent twice. After a restart it reads them back and continues
  each session with its deal (C6). It deletes a deal's keys when the deal ends (S5) or its deploy failed (B5). The keys never leave the
  buyer's machine. Keep the explicit session's purchase policy with the existing original deal identity and keys, sufficient to resume it without converting direct/manual mode to automatic or authorizing new funds. Do not use a separate fee or transaction-status record.
- **C10.** In the background use the authenticated actual Stream balance and G8's one shared calculation with seller admission. Count only distinct admitted but not settled business amounts not already reflected in that balance and the explicit native costs of required effects. An admitted request counts from its admission until its terminal outcome: `tee.request.closed`, proved Stream termination or a definitive no-certificate answer (P18). Use the configured DEAL_AHEAD as the commercial request-funding target: below DEAL_AHEAD request costs, bring the deal to 2 × DEAL_AHEAD request costs, funding only incremental actual G6 requirements. Observe the actual native result of each preceding dependent top-up before another. No synthetic rent per funding/request, duplicate epoch cost or new fee ledger. No next inside a request or to a closing deal. The automatic background funding target applies only to automatically funded deals. For a manually funded deal, send next only on the caller's explicit request for the exact incremental deal amount, with the existing separate approved tariff/native message attachments and existing dependent-action reconciliation. Do not automatically fund an uncovered request; report the existing admission/error outcome. All G8 and S3 rules and C6 closure obligations remain unchanged.
- **C11.** Keeps every chain read out of the request path, so no request waits for the chain; the buyer client applies it while it runs (scenarios 4.4 to 4.8). The buyer client follows the events it reads (§5.9) in the background, for the books of the models in
  use, its deals, the sellers of its offers and the parameters contract; a request never reads or writes the chain itself. The waits that
  remain are named once each: the order and the endpoint handover of a new deal, two blocks, at a session's first
  call and at a move (C2, C4), and the seller program's
  reads of a deal it does not know yet (P10).

### 5.10 Parameters contract

The parameters contract implements these rules; the seller program and the buyer client read its events in scenarios 4.3 to 4.9.

- **What it is:** The one contract holding buyer tuning, native market economics and the approved Book code selection. No providers, pairs, model registry or membership revision.
- **Who deploys:** GOSH multisig under K1/K2, once.
- **Who calls:** GOSH multisig set_tuning (#25), set_market (#27), set_book_code (#47); anyone receive (#19).
- **What it stores:** tuning and market. The approved Book selection is the existing native ring event, not a second stored registry.
- **Events:** tee.params.tuning and internal tee.params.market / tee.params.book_code.

- **N1.** Only the GOSH multisig may change tuning/market or approve Book code; unauthorized attempts have no effect. Retire set_pair, set_providers, set_book, request_market and their reply/notice methods in the new endpoint-market packages. Historical event/ABI definitions are readable only for their original packages.
- **N2.** Exact current numeric state:


  - `tuning`: one JSON object with exactly these fields, all unsigned integers:
    `pause_threshold` = `{"min_requests", "ratio_percent", "margin_points"}`, where an offer is paused when, over the
    window of C1, it has at least `min_requests` requests and its failure share is at least `ratio_percent` % of the
    median failure share of the model's other offers and at least `margin_points` percentage points above it
    (`PAUSE_THRESHOLD`); `recovery_share_percent`, at most 100 (`RECOVERY_SHARE`); `deal_ahead`, at least 1
    (`DEAL_AHEAD`); `rank_window_s`, at least 1 (`RANK_WINDOW`, in
    seconds). All are u32.
  - `market`: the values the books and their stream contracts apply, one JSON object with exactly these fields, all
    unsigned integers: `offer_lifetime_s`, at least 1, u32 (B2); `closing_s`, at least 900, u32 (S5); `stream_idle_s`, at least 1, u32 (S5); `commission_bp`, at most 10,000, u32 (G8); `referral_bp`, u32 in 0..10000 (X7), initially zero. The object also carries `book_keep` and `top_up`, u64 SHELL base units, in the existing seven-field encoding (N5). They are the fixed B10 values `BOOK_KEEP` and `TOP_UP` published by the GOSH multisig under N3. Both start at zero. Zero `TOP_UP` disables the transfer. Historical six-field payloads decode with `referral_bp` = 0.


  Starting state, set by init: `market` =
  `{"offer_lifetime_s": 20000, "closing_s": 1200, "stream_idle_s": 3600, "book_keep": 0, "top_up": 0, "commission_bp": 50, "referral_bp": 0}`, and `tuning` =
  `{"pause_threshold": {"min_requests": 10, "ratio_percent": 200, "margin_points": 5}, "recovery_share_percent": 5, "deal_ahead": 10, "rank_window_s": 1800}`,
  the starting values of §6. `init` emits `tee.params.tuning` with the starting tuning.
- **N3.** set_tuning{tuning} (#25) and set_market{market} (#27) replace the respective complete N2 object after exact schema/width/bounds and event checks; malformed or unauthorized calls have no effect.
- **N4.** set_tuning emits tee.params.tuning. At Init and set_market publish numeric market as specified below. `set_book_code{selected_code_id,code_hash}` (#47) uses the existing compact ABI JSON encoding, both fields exact lowercase 32-byte hex. The GOSH multisig-only call publishes the approved pair atomically as `tee.params.book_code` in the same internal event ring, keyed by the full K1 Parameters address and standard hash_u64_le of the exact event name. Book uses the latest event visible in its native snapshot (K4), not an off-chain notification. No provider/model/Book membership publication.


  At `init` and on `set_market`, publish the current `market` as the internal event `tee.params.market` in the
  global ring (§3.1), keyed by the full K1 parameters contract address and event class `0x0fdd0f8eb92c016d`
  (`hash_u64_le` of the UTF-8 event name). For a contract call, the latest event visible in the message's AVM
  snapshot governs (B13). That snapshot uses the reader's block-start state and committed thread references,
  so writes in its own block or in a newer unreferenced block are invisible.
- **N5.** N3 uses existing method IDs and one ABI bytes wrapping exact compact UTF-8 JSON. Sorted keys, compact encoding, standard JSON escaping, exact integer lexemes, no duplicate/missing/extra fields; actual 500-byte event bound. The numeric market ring keeps its existing seven-field encoding (N2). No provider credentials or endpoint catalogue in Parameters.
- **N6.** Errors: unauthorized, malformed, actual native funding/limit refusal where applicable.
- **N7.** Retired membership protocol; historical packages only. No new compatible Book requires any provider or model approval.


### 5.11 Order contract (`miner.order`)

The order contract implements these rules; it acts in scenarios 4.1 and 4.10.

- **What it is:** The contract of one module operator that takes orders for a machine with a miner.
- **Why it exists:** A seller orders its machine on chain against a set price, and the module operator's deployment
  module needs one place to read its orders from.
- **Who deploys it, and when:** The GOSH multisig, once for each module operator, by an internal message into the GOSH DApp (K1, K2); this admits the module operator.
- **Who calls it:** A seller wallet: `order` (#30); its module operator: `set_hosting` (#31), `transfer` (#34), `admit` (#2) and `retire` (#40); at the GOSH multisig's order contract also the contract with the deployer and miner code: `admit` (#2) and `retire` (#40); the GOSH multisig: `lock_code` (#41) locks its code (K4); anyone: `receive` (#19).
- **What it stores:** `hosting` (R1), `orders` (u64, the last order number), `admitted` (the
  admitted miner release ids, each with its `retire_at` once retired) and `code_locked` (K4).
- **What it sends:** The change of an overpaid order to the ordering wallet (R2), and the money of the orders to
  its module operator on `transfer` (#34).
- **Which events it emits:** `deploy.order`, `miner.order.hosting`, `tee.code.locked`.
- **In which scenarios it acts:** 4.1 and 4.10.

Rules:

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
- **R2.** Takes an order only with the price paid and publishes it with its number and its wallet, so the deployment
  module finds every order and knows where its answer goes; the order contract applies it when `order` arrives
  (scenario 4.10). The contract checks only the hosting list and admitted release ids; the module operator
  keeps them deployable by R1 and R6. An unservable paid order stays open until a module release can serve it (D4). There is no per-user or per-payer server-count limit. R2 payment alone is not a miner registration; simultaneous mining uses independently funded trading wallets (W3/W6). External clients may group wallets without a protocol identity registry. order{provider, release_id} (#30) from any wallet: provider is the number of an entry of `hosting`, else `unknown_provider`; `release_id` is 32 bytes in `admitted`, else
  `not_admitted`; the attached value is at least that entry's `price`, else `underpaid`; a body of another form,
  else `malformed`. A refused order returns its R4 failure status and commits no state, event or outbound
  message; the runtime returns the attached value by the same failure settlement as every failed internal call
  (R5). The contract sends nothing on refusal. Effect of an accepted order: `orders += 1` and emit
  `deploy.order{order = orders, wallet = sender, provider, name, release_id, price}` with the entry's `name` and
  price. For ordinary R2 with callback requested return the assigned nonzero counter as exactly u64le[8] in the actual native success response (R5/W6); no separate acknowledgement call. The contract keeps exactly that price and sends the change, the attached value minus `price`, back to
  the ordering wallet with `receive` (#19). This successful change message pays its own network fee from
  the change, and change that does not cover that fee is not sent. The
  caller always pays its own gas and FUEL reserve. The change's outgoing reserve must not be copied from
  the inbound reserve or chosen by the caller: only the outgoing payment's required fee may reduce change.
  A caller-chosen reserve cannot reduce the amount returned. The change pays the approved fixed outgoing funding of its `receive` under G6; AVM alone selects the route.
- **R3.** Gives the money of the orders to the module operator, which alone decides where it goes next; the order contract applies
  it when `transfer` arrives. `transfer{amount}` (#34) only from the module operator, the deploy's `owner_id` (K1), else
  `unauthorized`; `amount` is a u128 in SHELL base units not above the contract's balance less the held prices of its daughter orders (R7, GOSH_Sandbox_Canon_Changes.md C15.8) and the approved fixed outgoing funding of this transfer's `receive` under G6, else `malformed`. Effect:
  send `amount` to the module operator with `receive` (#19). The order contract pays its own execution and
  storage costs from order money.
- **R4.** Lists the error codes of the order contract, so a caller can tell why a call failed (scenario 4.10).
  Codes (§3.2): `unauthorized`, `malformed`, `underpaid`, `not_admitted`, `unknown_provider`, `full`.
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
  stored JSON array. Topics are the contract's address (§3.1). Calls other than ordinary accepted R2 order return no data. An ordinary accepted R2 order with callback requested returns its assigned nonzero counter as exactly u64le[8] through the native successful callback; emits deploy.order, `set_hosting` emits `miner.order.hosting`, and `transfer` sends the money (R3).
   Native refusal/receiver fees and callback settlement follow the selected SDK/runtime under G6/G11 and X11.3. This is distinct from successful R2 change through receive; no additional application refund on a native failure.
- **R6.** Takes miner release ids only from the contract with the deployer and miner code and from its module operator, so sellers cannot
  admit their own images (scenario 4.1). `admit{release_id}` (#2) only from that contract, which sends it only to the GOSH multisig's order contract (K3), or from the module operator, else
  `unauthorized`, adds `release_id` to `admitted`; an id already there changes nothing. An `admit` of a new id while the contract has no room is
  `full`, and the GOSH multisig admits a release itself only to restore one refused with `full` after it has retired
  another. `retire{release_id, retire_at}` (#40) only from that contract, which sends it only to the GOSH multisig's order contract (K3),
  or from the module operator, else `unauthorized`, stores `retire_at` with `release_id` in `admitted`, else `not_admitted`; until `retire_at` the
  release is admitted as before, and from `block_time >= retire_at` on it is not in `admitted`: an `order` of it
  is `not_admitted`.

### 5.12 Deployment module (runs in a Nitro enclave)

The deployment module implements these rules; they act in scenario 4.10. The deployment itself, its checks and its
answer bytes are in T §22.

- **What it is:** GOSH's program, run by a module operator, that orders a machine for a seller at a hosting provider and certifies it.
- **Where it runs:** In an AWS Nitro enclave, registered through the Nitro verifier contract (4.2, V8).
- **What it reads:** The `deploy.order` events of its module operator's order contract, the `deploy.result`, `tee.verifier.times` and Nitro K4 policy notices
  events of the Nitro verifier contract, `tee.release.added` of the
  contract with the deployer and miner code and `tee.module.active` of its own wallet (D1).
- **What it sends:** Through its own standard wallet, whose key is the module key: `deploy_answer` (#32); to the
  hosting provider's console: the calls of its console plugin (T §22).
- **In which scenarios it acts:** 4.10.

Rules:

- **D1.** Takes deployment orders only from the chain, read the way the seller program reads it, so an order needs
  no connection to the module and no new mechanism; the module applies it while it runs (scenario 4.10). It runs an
  order only once it has checked its `deploy.order` event in that event's block (3.1). The module
  computes its module operator's order contract from the `owner_contract` of its owner binding (K1, T §9.2) and takes
  orders from no other contract, and none before it is bound. It
  follows that contract's `deploy.order` events and the `deploy.result` events from a Block Manager of the network (3.1),
  in the background, as the seller program does (introduction, P10), from the order contract's deploy on. A failed read of these events is repeated after at most `DEPLOY_RETRY`. An open
  order is a `deploy.order` event with no success `deploy.result` event of the same module operator and order number. Each
  module operator runs exactly one serving module instance as an operating rule; it runs one attempt of an open order at a time
  (T §22). TLS to the Block Manager terminates inside the enclave (introduction, 3.1), so the parent relay
  cannot invent orders. It also follows the Nitro verifier contract's K4 successful selections and authenticated policy openings (historical `tee.policy` only for old releases) and `tee.verifier.times` events:
  it exits, so that its restart makes a new key, when a passed critical
  change has an `effective_at` later than its start, the newest block time of the first event view it accepted, and answers `POST /v1/attest`, through which it
  registers (V8), only while its event view, whose lag it measures as in P10, is at most that contract's current
  `challenge_s` (V11) behind, else `503 not_ready` (T §22): a report answers a one-time number of at most that age. It
  checks the current view before entering attestation processing and again before it responds. It also exits, so that its restart
  makes a new key, when the latest `tee.release.added` (K3) of the contract with the deployer and miner code names a
  module release other than its running image.
- **D2.** Answers resolved attempts through its own wallet with a signature made in its TEE, so the Nitro verifier
  contract can check the answer without trusting the module operator; the module applies it when a deployment ends (scenario
  4.10). It signs the answer of T §22.6 with its module key and sends `deploy_answer` (#32) to the Nitro verifier
  contract with `send` (#18) of its standard wallet, whose key is the module key, with the ingress nonce from the
  time in milliseconds (W1). After a successful `recheck` (T §22) it sends the same way a success answer with
  `order = 0`, `attempt = 1` and `wallet` = the wallet of the order that delivered the machine; it sends it
  once, D3 does not resend it, and a restart drops it. A process restart
  creates a new module key and therefore a new wallet address.
  After each start the module operator deploys that wallet, tops it up with `receive` (#19) and registers the module
  (V8); the previous wallet's balance
  cannot be moved because its key is lost, so the module operator funds small amounts. Delivery requires funded native execution and reconciliation; it sends
  each answer once initially, and retries only as D3 specifies.
- **D3.** For the original operator, order, attempt, wallet, answer digest and native W1 identity use the existing authenticated native account/event/input/history reader. On restart derive prior module wallets from authenticated tee.module.active and observe the relevant finalized business state/events and the specified native callback where needed. Await native finality or definitive rejection of unresolved native effects; no local deadline, missing event, speculative upper-bound timer, method-only match or new journal may determine their status. A succeeded Nitro execution and subsequent W6 are distinct native facts; never send a new answer merely because W6 has not appeared. A new eligible business attempt follows an actual native result and the exact authenticated provider resource/cleanup history. Retain actual success certificate and resource identities. Do not require a separate durable transaction-status API, common cut or fee reconciliation. Use existing finalized business state/events and native callbacks under M G6/P19.
- **D4.** A failed attempt reports failure, not the end of the paid order; the order stays open until success.
  Progress is conditional on D3; the module applies this rule after each reconciled failure answer (scenario 4.10). The next attempt
   starts after the actual finalized failure result and D3's applicable provider/business eligibility; DEPLOY_RETRY, if required for a real provider operation, is only provider pacing and never a native outcome or retransmission trigger.
  Each order's initial attempt or startup recovery waits for active module registration; after that
  order is initialized, subsequent retry attempts do not wait for registration to remain active.
   Submit an initial answer once. After a definitive native rejection reread eligibility and current registration/funding and take the authorized D3 decision. A genuine W4 not_active requires current registration; a genuine malformed/unauthorized/bad_answer or evidence mismatch requires correction, not retry by waiting. A non-final result is awaited.
  The next attempt reuses what the failed attempt left: the machine it named,
  deployed onto as an existing machine of the module operator's account (T §22), or a new machine when the
  failed attempt left none, the console refuses it, it is due for deletion or the attempt ended with
  `measurement_mismatch`.
  A mismatch machine is deleted and the next attempt orders a new one; a failed shutdown (`stop`)
  also forbids reuse of that machine, so an unconfirmed stop cannot send it back into service.
  Within one attempt, a machine on a host the policy does not admit is stopped, deleted and replaced
  without an answer (T §22.2); after `WRONG_HOST_LIMIT` such machines the attempt fails with
  `policy_rejected` at `certify`, and the order goes on as after any failure. The module deletes unused machines and old images to prevent
  failed attempts from leaving costs with the module operator. After the failure answer and before the next attempt, it deletes
  each machine it will not reuse, including one the console refused, and the old images left by failed attempts,
  including those on a reused machine. Up to 16 failed or unconfirmed deletions of this order, oldest first,
  are reported in the next attempt's signed answer. All remain due for retry at `DEPLOY_RETRY` intervals,
  even after success. After a restart of a successful order, label discovery recovers all machines and images
  except every delivered resource whose ID matches any authenticated success result's
  `machine_id_sha256` or `image_id_sha256` for that resource kind, including deletions omitted from
  the bounded list (T §22.6). Each attempt is numbered in
  its answer (T §22.6).

## 6. Constants

| Constant | Value |
|---|---|
| Market commission | `ceil(amount × commission_bp / 10,000)` of each paid invoice's amount, 50 hundredths of a percent (0.5 %) of the paid tokens; the starting `market.commission_bp` (N2), copied into each deal's terms (S1); paid to the book with `closed` (G8, S3) |
| Handover backing | Exact seller allocation for one deal under G6/G8/B5, preserved in S1; returned net of the approved fixed outgoing funding on handover, or original buyer priority then seller on no handover. |
| Native network costs | G6/G8; only actual selected AVM execution/storage requirements, no independent reserves; distinct from documented fixed tariffs under G6. |
| Final-close availability | The earlier five-day duration is a conditional business availability target, not an additional reserve or funding cushion. Actual AVM storage/execution funding only, or a documented fixed tariff under G6. |
| Small mining epoch (S10) | 300 s |
| `DEAL_AHEAD` (C2, C10) | 10 request costs, the starting state of the parameters contract (N2), tuned after live runs (§7); a deal is ordered with, and topped up to, `2 × DEAL_AHEAD` request costs when its free money falls below `DEAL_AHEAD` |
| Account initialization | K2/P7/G6 apply actual native Init and storage/execution requirements. Retain the fixed START_BOOK attachment for the selected profile. There is no additional START_SHARED contingency. |
| `DEPLOY_RETRY` (D3, D4) | 600 s: pace a provider attempt after an actual failed attempt, outstanding provider deletion (including after success), and a failed event read under D1. A read retry obtains evidence only. Use actual native finality or definitive rejection for the original signed answer under D3. |
| `WRONG_HOST_LIMIT` (D4) | 3: the machines of one deployment attempt that may land on hosts the policy does not admit before that attempt fails (T §22.2) |
| Hosting providers and their prices (R1) | not set yet; each module operator sets the `hosting` of its order contract with `set_hosting` |
| Shared funding (B10) | Fixed `BOOK_KEEP` and `TOP_UP` from the valid N2 market snapshot, both zero at Init. The GOSH multisig publishes the selected profile values under N3. The B10 transfer uses the approved fixed G6 outgoing funding and precedes B9. |
| Offer lifetime | 20,000 s from `signed_at`, renewed by the seller; the starting `market.offer_lifetime_s` of the parameters contract (N2), applied by the books (B2, B13) |
| Closing time | 1,200 s after a deal's first `close`: invoices and refusals are still accepted, then a second `close` ends the deal (S5); the starting `market.closing_s` (N2), copied into each deal's terms (S1) |
| `STREAM_IDLE`, deal idle time | 3,600 s after the deal's last funding, invoice or refusal; each of them restarts it, and then anyone may close the deal; the starting `market.stream_idle_s` (N2), copied into each deal's terms (S1) |
| T, stall threshold | 20 s, counted by the miner from sending the request to the provider (T §10.6, §17) |
| `RANK_WINDOW` (C1), offer history and rank window | the last 1,800 s (30 minutes) of offer history (C1); the starting state of the parameters contract (N2), tuned after live runs (§7) |
| `PAUSE_THRESHOLD` (C1) | an offer is paused when, over the window, it has at least 10 requests and its failure share is at least twice the median failure share of the model's other offers and at least 5 percentage points above it; the starting state of the parameters contract (N2), tuned after live runs (§7) |
| `RECOVERY_SHARE` (C1) | 5 % of new sessions, kept for every offer (C1); the starting state of the parameters contract (N2), tuned after live runs (§7) |
| Provider endpoints and models | No network whitelist; actual canonical endpoint grants, discovery, qualification, signed offers and buyer filters (T §4, G10/P8/C1). |
| Session key | `session_id`; without it, the SHA-256 of the first system or developer message and the first non-system message |
| One-time number lifetime | 600 s; the starting `challenge_s` of each verifier contract (V11) |
| Registration lifetime | 86,400 s or less under actual V6 authenticated collateral expiry and applicable release retirement; the starting `registration_s` of each verifier contract, which puts the expiry into `verified` (V6, V11) |
| Registration renewal (P5) | halfway between `issued_at` and `expires_at` |
| Buyer endpoint port | 8701 |

## 7. Open values

Tuned after live runs (the starting values are in §6, chosen close to how routers pick providers; each is changed
only by measurements of live runs, and only by the GOSH multisig with `set_tuning` in the parameters contract, N3; the
values the contracts apply change the same way with `set_market`, N3, and `set_times`, V11):

- `PAUSE_THRESHOLD`: how much worse than those of the model's other offers an offer's failures over the last
  `RANK_WINDOW` must be before the offer is paused (C1).
- `RECOVERY_SHARE`: the share of new sessions still given to a paused offer, so its recovery can be seen
  (C1).
- `DEAL_AHEAD`: how much free money the buyer client keeps ahead in each deal, in request costs at the deal's
  worst-case reserve (C2, C10). It is at least the number of requests one session may start within one top-up
  round trip: the `next`, the `fund` and the seller program's view of them (P10).
- `RANK_WINDOW`: how far back the buyer client counts an offer's results for its rank and pause (C1).

To set:

- The starting list of hosting providers and their prices in the GOSH multisig's order contract (R1).
- Qualify the selected mamaboard catalogue and native mining-root system-mint designation under TEE_Boosts_NACKL.md; no second reward mechanism.

Future development:

- Buy orders. A buyer posts its own price for a model and waits for a seller that accepts it, so it gets the price
  it needs instead of the spot price of the current offers. Not specified yet: today a buyer takes one offer
  at its prices (B4).

To measure:

- Native route, receiver reserve, storage/rent and actual charge/refund at the selected SDK/runtime profile and maximum legal state. Derive every retained funding amount from an explicit native requirement; list each documented fixed tariff under G6 apart from it, and no reserve beyond both.
- FUEL of the order contract's `order`, `deploy_answer` with its `deploy.order.success` or `deploy.order.failure`, the book's `order` with its deploy, `next` with its `fund`, `close`, `invoice`, `closed`, `ended`, `verified`,
  `sell` with its offer signature check, `withdraw`, `reclaim`, `set_market`, `set_tuning`,
  `admit`, `retire`, and `receive`, each at the bounds of G6, which gives the reserve of every message to
  it; the largest state that the runtime replaces in full depends on the network's threshold (65,536 bytes of
  account image on the stand, network value TBD).
- The throughput of one book, which handles every order of its model in sequence.
- Offers per 1 MiB of book state, including several full endpoint URLs of the same seller wallet.
- Verifier contract cache entries and challenges per quota, and the cost of keeping the challenge set
  full.
- The largest `deploy_answer` body (including 16 deletion failures), the `sell`, `withdraw`, `order` and `reclaim` bodies with maximum endpoint/digest encodings of G12, the deploy body of every system contract, including the stream contract, and the largest TDX and SNP `verify` body,
  wrapped in the wallet's `send`, against the network `max_body_size` (65,536 bytes on
  the stand, network value TBD).
