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
- The seller program, the buyer client and the deployment module send their messages through the network nodes named in
  their network settings; the AVM SDK follows to the block producer. A message that a node does not take goes unchanged to
  the next node; after a round without success it goes again after 1 s, 2 s, 3 s and so on, until it expires (W1). Once a
  node took it, the program reads on for its effect. While none is seen, the same signed bytes go to the next node after
  5 s, then after 10 s more, 15 s more and so on, until the effect, the native consumption, a definitive refusal or the signed
  expiry. A refusal of a later copy settles nothing, since an earlier one can have run. Other messages do not wait for it. They and
  the seller's client read the contracts' events (3.1) from a Block Manager of the
  network over TLS, through its `blockchain { avm_events }` (AVM `event-log.md`, Block Manager AVM Event Index). They
  trust the AVM SDK and the checks that the SDK itself makes, and check nothing of the chain on their own: they take
  the Block Manager's rows as the chain's events, and an event missing from its rows is a defect of that Block
  Manager. The seller program and the deployment module read only the Block Managers that their measured
  release names in order by their HTTPS origins, and check each certificate against the release's trust roots, so
  neither the host nor the parent relay can put another one in their place; the buyer client and the seller's client
  read those their user sets. A program reads one of them at a time and goes on at the next one by itself (3.1).
- No inference request waits for a message to the chain or for its processing. Each deal holds money ahead of its requests, the seller program admits each request from its own state,
  and the seller program and the buyer client follow the chain's events in the background (G8, P10, C8 to C11).
  No request triggers a chain read. A request may wait for the background event view (P10).
  When something goes wrong, the buyer client moves the session to another offer at once (C4).
- Each program follows the events it needs from the Block Manager (3.1), which delivers nothing unasked: it starts
  a read of its events at the pace of §3.1; the block production time of the network is `time_to_produce_block_millis` of the
  network's global configuration (Acki Nacki `SPEC.md`); a read
  without an answer is asked again as 3.1 states, and any other failed read as its program's rule states (5.8, D1).
  No request waits for it.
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
- The wallet upgrades under its own owner key; Boosts upgrades only by its own canonical wallet; Books upgrade on the latest GOSH multisig-approved Book code event. Each preserves its address and original business obligations (K2/K4, W1, B13, N4). Stream remains immutable; Parameters has no new upgrade authority. The three verifier contracts, the contract with the deployer and miner code, the order contracts and the mining root contract retain the existing K4 governance. Only the GOSH multisig writes into the contract with the deployer and miner code. Package-version publication alone changes no deployed account.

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
  of the session's requests, pays the seller's invoices and returns the rest to the buyer when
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
  publishes offers, accepts buyers' requests, passes them to the miner and sends invoices
  for each deal.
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
| inference request | One OpenAI Chat Completions call of the buyer's application: `POST /v1/chat/completions` with `model` (the canonical model name), `messages` and, if the application wants them, `max_tokens` and `stream`; or one call of another operation of the offer's text, `POST /v1/<operation>`, with its own body that names the `model`. The buyer client passes the body to the seller unchanged, except that it always asks for a stream (C0). In this document "request" always means this inference request. |
| session, session key | The calls of the buyer's application that belong together, such as the turns of one chat. The buyer client maps a call to its session by the session key (C7). |
| deal | One stream contract: one session of a buyer with one seller and one provider. It holds money ahead of the session's requests and serves them until it closes (S5). |
| request number `n` | The number of a request in its deal: 1, 2, 3, …, chosen by the buyer client and sent in `Tee-Request` (C8). The pair (stream address, `n`) names one request (G1). |
| offer | A seller's rates for one (model, canonical HTTPS provider endpoint) and that exact endpoint, signed in its TEE by the miner key (G10). Within one book the offer is identified by (seller wallet, provider id) and lives the offer lifetime, 20,000 s at the start. |
| rates, line, text | A seller's price list (G3): the hash of the offer's text and one or more lines. A line is one price for one kind of work, for example input tokens, pictures or milliseconds of film. The text says which operations the model has and where the number of each line stands. |
| provider endpoint / provider id | Canonical public HTTPS base URL in T §4. In the native compact index and bounded events only, provider id is the derived raw 32-byte SHA-256 of those exact URL bytes, never a chosen slug or registry entry. The Book retains and exposes the actual readable URL in the signed offer and freezes it in S1; C1 opens it from `tee.offer.endpoint` or the state of the Book. |
| model parameters | The provider's actual discovered API model identifier and available metadata, the offered context length and actual supported limits (T §4/11.3). No on-chain model catalogue. Unavailable metadata is unknown. |
| inference provider | Any operator-selected canonical HTTPS endpoint compatible with the measured adapter, with verified TLS, actual usable model, valid response/usage format and demonstrated capacity. No centrally admitted provider or model list. TLS authenticates the endpoint, not weights, provider-internal execution, billing or protected processing. Hosting console/release admission under K3 is separate. |
| tuning values | The values `PAUSE_THRESHOLD`, `RECOVERY_SHARE` and `RANK_WINDOW` of the buyer client, held by the parameters contract (N2) and changed after live runs (§7). |
| certificate, status | The miner's signed record of one inference request, TMU5 (T §12.3), signed in the seller's TEE. Status 1 is an answer, 2 a probe, 3 busy, 4 refused before the first token, 5 failed after the first token, 6 an answer with a malformed tool call, paid like 1. Its `code` is the HTTP status of the outcome (T §12.3). |
| probe | A short non-billable test inference request to check the actual provider channel, with bounded concurrent groups under T §10.9. The miner retains its receipt. Seller offers only within still-valid demonstrated capacity (P8); a pending or failed higher trial authorizes no extra sales, and the market never sees probe certificates. |
| failure | A seller-side failure of a request, as a router counts it: a 5xx error, a setup error of the seller's provider access (`401`, `402`, `404`, `405`, `408`, `410`, `421`, `423`, `424`, `426` and `498`), no connection, a connection that breaks before the first token (C4), a deal that ended without its endpoint handover (S5), or a break after the first token. `400`, `413`, `422`, `403`, `451`, `499`, `429` and status 3 (busy) are not failures. For C1, each failure counts for the offer identified by the deal's seller wallet and provider id. C1, C4 and the probe of the miner (T §10.9) cite this list. |
| rank | An offer's uptime over the last `RANK_WINDOW`: the share of requests of its deals that did not fail (C1). |
| reserve | The most one inference request can cost at the seller's prices (G3). |
| deal money | The SHELL the buyer sends into a deal through the book: its first money with `order`, and each top-up with `next` (G8). |
| free money | The money of a deal that no settled result and no admitted request uses yet (G8). |
| commission | The deal's `commission_bp` hundredths of a percent of each paid answer's amount (0.5 % at the starting value), paid by the deal to the book with `closed` (G8, S3); deal money that is not spent carries none. |
| native network costs | Actual committed native execution, delivery, reserve, returned value and rent under G6/G8, kept distinct from a documented fixed tariff under G6. |
| handover backing | Seller's funded backing for one deal under G6/G8/B5; returned net of the approved fixed outgoing funding of its `receive` (G6) after the signed handover, or used to protect the buyer's principal under S5 if no handover. |
| shared contracts | The contract with the deployer and miner code, the three verifier contracts, the mining root contract, the parameters contract, one of each, and the order contracts, one per module operator. |
| DApp, GOSH DApp, `owner_id`, package ids | A DApp is an AVM application zone; its id is the `account_id` of the contract whose external deploy created it (K1), and only a contract of a DApp deploys another one into it. The GOSH DApp holds the contracts GOSH deploys; its id is the `account_id` of the GOSH multisig. Each user's wallet and each book has its own DApp, and a book's stream contracts live in the book's DApp. Use the existing AVM routing and reserve rules under G6; the application does not classify paid or local-free routes. `owner_id` is an input of the address formula and gives no control. A package id is the stable identity of the published package (K2). A K4 code selection in that package keeps its package id and the accounts' K1 addresses. |
| SHELL base unit | The smallest unit of SHELL. |
| ingress nonce | A number in each signed message that must be larger than the last one this wallet accepted. |
| `config` | The seller's settings for the seller program: the seller's prices for each configured (model, canonical provider endpoint), the seller's private endpoint and the collateral key. The seller, not the TEE, writes it and sends it to the miner through the operator API (P2). |
| first token | The first content event of an answer. Every answer to the buyer client is a stream (C0), so every request has one. |

## 3. Calls

The last column says how the message is signed in the TEE when it carries a seller's responsibility (introduction):
"report" for the hardware's attestation report, "binding" for the miner's owner binding, "TMU5" for a request
certificate, "list" for G4, "offer" for the miner's offer signature (G10), "handover" for the miner's encrypted endpoint signature (T §10.11), "answer" for the deployment module's signed deployment
answer (T §22.6), and "none" for a message that carries no seller's responsibility.

| # | who -> whom | call | what happens | TEE signature |
|---|---|---|---|---|
| 1 | GOSH multisig, or the contract itself with an empty body (K3) -> contract with the deployer and miner code | `add` | A new release is recorded, or its admissions continue (K3). | none |
| 2 | contract with the deployer and miner code -> verifier contract, and the GOSH multisig's order contract; module operator -> its order contract | `admit` | The verifier contract learns the measurements of the new release; the order contract learns the admitted miner release ids. | none |
| 3 | wallet -> verifier contract | `challenge` | The verifier contract gives the caller a fresh one-time number for its next report. | none |
| 4 | any account (an internal message with SHELL) -> SNP or TDX verifier contract | `prepare_collateral` | The platform certificates are checked once and kept for later reports. | none |
| 5 | wallet -> verifier contract | `verify` | The report is checked against the one-time number. | report, binding |
| 7 | verifier contract -> wallet named in the owner binding, or the deployment module's wallet | `verified` | The wallet stores or renews its miner's registration, or stores its module's registration. | report, binding |
| 8 | seller program, with the seller's key (external message) -> new spot order book, at its address funded with its start balance | deploy | The book of any valid (model, flags) is created in its own DApp. | none |
| 9 | seller wallet -> spot order book, with money | `sell` | The offer signed by the miner key is stored with the wallet's registration for its exact signed provider endpoint in this book; its money adds to that offer's handover funds. | offer |
| 10 | seller wallet -> spot order book | `withdraw` | The sender's offer for the named provider id is deleted and its handover funds return to the seller wallet. | none |
| 11 | buyer wallet -> spot order book, with money | `order` | The buyer opens a deal at the terms of the offer identified by the seller wallet and provider id and brings its first money; that offer gives the deal its handover fee. | none |
| 12 | spot order book -> new stream contract, with money | deploy | The deal is created with the selected offer's exact provider endpoint in its terms and holds its money. | none |
| 13 | seller wallet -> stream contract | `invoice` | The seller bills a list of results. An empty bill only says that the seller works; the last bill ends the deal (S2, S5). | list |
| 14 | buyer wallet -> stream contract | `refusal` | The seller refused request `n`; nothing is paid. | TMU5 |
| 15 | stream contract -> spot order book, with actual commission | `closed` | The book learns the results of the list. | none |
| 16 | stream contract -> seller wallet | `paid` | The seller wallet learns the paid work of one small mining epoch of the deal. | none |
| 17 | buyer wallet, or anyone more than 1,200 s after the seller's last message -> stream contract | `close` | Asks the seller for his last bill; after the seller's silence it ends the deal and settles the original buyer and seller entitlements under S5/S9. | none |
| 18 | key holder (signed external message) -> wallet | `send` | The wallet sends one message on its key holder's behalf and emits `tee.wallet.sent`. | none |
| 19 | anyone -> any contract of the market, with money | `receive` | The account's balance grows. | none |
| 20 | buyer wallet -> spot order book, with money | `next` | The buyer tops up an open deal; the book forwards all of it. | none |
| 21 | spot order book -> stream contract, with money | `fund` | The deal's money grows. | none |
| 22 | stream contract -> spot order book, with the rest of S5 if any | `ended` | The book learns that the deal closed and whether it had its handover. | none |
| 25 | GOSH multisig -> parameters contract | `set_tuning` | The tuning values are replaced. | none |
| 26 | GOSH multisig -> verifier contract | `set_times` | The one-time number lifetime and the registration lifetime of that verifier contract are replaced. | none |
| 27 | GOSH multisig -> parameters contract | `set_market` | The current market values are replaced and published (N4). | none |
| 30 | seller wallet -> order contract, with money | `order` | The order contract takes the price, numbers the order and publishes it. | none |
| 31 | module operator -> its order contract | `set_hosting` | The list of hosting providers, each with its number and its price, is replaced. | none |
| 32 | deployment module's wallet -> Nitro verifier contract | `deploy_answer` | The Nitro verifier contract checks the module's signed answer to one order. | answer |
| 33 | Nitro verifier contract -> seller wallet that placed the order | `deploy.order.success` or `deploy.order.failure` | The seller wallet receives the checked answer: `deploy.order.success` with the `DeployCert` ends the order, and the wallet keeps its machine (W6); `deploy.order.failure` reports one failed attempt with its step and console IDs, and the order stays open. | answer |
| 34 | module operator -> its order contract | `transfer` | The order contract sends the money of the orders to its module operator. | none |
| 35 | seller wallet -> stream contract | `handover` | The encrypted endpoint, signed by the miner, is published for the buyer, and unused original seller backing returns under S9; a later `handover` publishes a new endpoint and returns nothing. | handover |
| 38 | GOSH multisig -> contract with the deployer and miner code | `retire` | A miner release is set to leave the admitted list at `retire_at`. | none |
| 40 | contract with the deployer and miner code -> verifier contract, and the GOSH multisig's order contract; module operator -> its order contract | `retire` | The verifier contract and the order contract learn the `retire_at` of a miner release. | none |
| 41 | GOSH multisig -> verifier contract, contract with the deployer and miner code, order contract or mining root contract | `lock_code` | The code of that contract cannot change any more (K4). | none |
| 42 | anyone -> spot order book | `reclaim` | The money of an order whose deploy failed returns to the buyer wallet and the seller wallet. The caller supplies the counter and the provider-bearing terms (B14). | none |
| 43 | seller wallet -> its Boosts contract, with money | `boosts.paid` | The Boosts contract records that work. | none |
| 44 | AVM -> account requesting callback (G11) | original effect's registered callback handler | Apply authenticated success or refusal under G11 and the requesting rule. | none |
| 47 | GOSH multisig -> Parameters | `set_book_code` | Publish the approved same-package Book selection and hash (K4/N4). | none |

The numbers 23, 24, 28, 29, 36, 37, 39, 45 and 46 are not used and are never given to another call.

### 3.1 Events

Except for the internal `tee.params.market` and `tee.params.book_code` events (N4), every contract emits an `ExternalEvent` (AVM `event-log.md`) for each state change that the seller
program, the buyer client or the deployment module needs, or that an observer of the market reads, such as the admitted releases, the
active deployment modules and the paid work; the outcome of every action that a contract performs for its caller can be read: from an event of that contract; else from an event of the contract that sent it the call or that it tells of the action (for example an admission or retirement at a verifier contract, a list or a buyer refusal at a stream contract, `market.next` at a book, a relay of the Nitro verifier); else by the sender of the call from the answer to it (for example the operator's `transfer`, `admit` and `retire` at its order contract, R3 and R6, `book.eligibility_sync`, and a code upgrade of a wallet, K4). A contract also emits one for each refusal of a message it sent that the AVM reports to it (G11); events are committed only when the execution succeeds. The seller program, the seller's client, the buyer client and the deployment module read these events from a Block
Manager of the network (introduction), including the internal `tee.params.market` event, with its query `blockchain { avm_events }` and the filters they need
(`src_dapp_id`, `src_account`, `event_name`, `time_from`). A program pages each query in ascending `chain_order` until a
page has no next page, resumes it after the last `chain_order` it read from that query (`after`), and starts a query
without one at its first row. Only the lists of results (`tee.request.closed`) of a Book may start later, with
`time_from`: at the last `RANK_WINDOW` (C1) or, if it is earlier, at the opening of the program's oldest deal in that
Book that has not ended or whose requests it still has to account for. It applies a row only when the row's `src_dapp_id` and `src_account` are those of the
contract that its rule names as the emitter; a row whose `fields` do not have the form that its rule fixes is
skipped, and the other rows read with it are applied. A program starts a read of its event view every 5 s or, while waiting for the effect of a message of its own, once per block production time, in either case at once after a longer read. Whoever paid for a deal or an order, as the buyer client and the Sandbox client do, waits for its delivery or refusal as for the effect of its own message. The seller program also reads once per block production time while a paid Sandbox order is not delivered yet, and the buyer client while a call of its application waits for the view. A program reads the events of a contract only as long as one of its rules can need a later one: of a deal until it has read its stream contract once more after the deal's `tee.stream.ended` or `tee.stream.failed` event; of a seller wallet, for a buyer, as long as that seller has an unexpired offer or an open deal with it; of a Sandbox order, for the seller's client, until it has read the order once more after its `tee.sandbox.lease_closed` event. A read of its event view first takes the Block Manager's
newest block (`blockchain { blocks(last: 1) }`) and then the events; that block is the read's newest block, for the
lag of the view (P10, D1) and the guest clock (P13). A row's block is its `block_id`, and the block's time is the
row's `time`, the AVM block time in whole seconds, the same as that block's `gen_utime`; in the milliseconds of P13
it is that value times 1,000. When a Block Manager does not answer a request, or answers anything but a
success, the program asks the next one the same, and its reads go on where the usable answer came from. Its own answer
that an account does not exist (`account_not_found`) is usable. The read of one request fails only once every named
Block Manager was asked and none gave a usable answer; one whose
connection breaks, or whose place the network's front takes with a 5xx, was asked too. Any other one is waited for,
however late it answers; but a read of a Sandbox account's events, of one account's state or of whether
a call ran fails once each of them gave no usable answer for one block production time, and holds up
nothing else. The next read of a deal's opening, and of whether a call ran, takes the answer that came late; every
other read of an account's state asks anew, since a payment can have come after that answer. When none answers at all,
the request is asked on. At the
pace of the idle view it also asks the others for their newest block; when one had a newer block than the Block
Manager that it reads, its reads go on there; a health check alone never moves the reads. The network gives a block
and an event the same `chain_order` at every Block Manager, so `after` stays valid. Another Block Manager takes over
only once its newest block is not before what the program has already read, so no event is lost and none is applied
twice. Of a page of events only the part before an entry of its `gaps` counts; the events inside that gap are asked of
the other Block Managers. When none of them has given them yet, the read goes on after the gap, and,
unless every named Block Manager lacks them, that part of the query's history is missing for now: a question that is
still open stays open for the later reads, which take its answer whenever it comes, and each later read asks for the
part again. Its
events are applied once and in their place. An entry that ends before the
`avm.account.init` event of the queried contract or, when that has none, of the GOSH multisig counts for nothing, and
so does one of blocks that this query was already read past at another Block Manager. A program that lacks a part of
the history goes on working with the rest and reads the missing part later. While another Block Manager can still give
that part, also one that does not answer, the programs open no new deal and start no new order. A gap that every named
Block Manager reports holds them back only for the read that passes it. The absence of an event that the missing
part, or a gap which every named Block Manager has, can hold shows nothing: a call is not known to have never run (P19). Meanwhile the seller program takes no new
deal (P8, P10), finishes the running answers, sends their bills and closes idle deals; the buyer client sends no `order`
and signs no authorization for one, and keeps one that it already signed; the deployment module starts no server
for an order that was created before the end of the missing part, or that it found at its start, since an earlier
module can have served it, and serves the later ones. What decides an
authority from the whole history waits for the missing part: the seller's Sandbox part, which buys no server, the
sandbox supervisor, which delivers no new sandbox, and a sandbox customer, who opens no new connection. When none answers, the view only lags (P10, C11,
D1). A program may have several requests open at once to a Block Manager.
HTTP 429 sets the pause before the next request to that Block Manager: its `Retry-After`, or 1 s, 2 s, 3 s and so on
when that is longer; nothing else does. Meanwhile the requests go to one without a pause. An answer counts however late it comes. While a request has had no answer for one block
production time, the program asks the Block Manager's own health check (`GET /v2/readiness`) once per block
production time: when the network's front answers 5xx in its place, the request ends without an answer; otherwise
the request stays open and is sent beside it to the next Block Manager, to each first after one block production
time and then after pauses that double; the first answer counts. A request that ended without an answer tells
nothing about the chain; it goes to the next Block Manager and, after all of them, again once per block production
time until an answer comes. The Block Manager serves the events of finalized blocks only, and a program takes them as served over its
authenticated TLS connection. It trusts the AVM SDK and the checks that the SDK itself makes; it follows no BK set
and checks no block signature. The events themselves carry every value of a call or a transaction that a rule needs: a program
opens no block and no inbound message for it. The code of a contract is in no event: a program reads it from the block
that published it (K4). Every event carries the
contract's address in its envelope and as its one topic. The sole Sandbox discovery exception is tee.sandbox.order_created: exactly two topics, its full order address and pinned order package id; event class = u64le(BLAKE3(ASCII exact event name)[0..8]) under GOSH Sandbox §2/S7. Other event classes retain their emitter conventions. Unless its rule says otherwise, a field that is an address has
its 64 bytes `dapp_id ‖ account_id`, of the AVM kind `Address` or `Data`; a key, a hash, a signature, JSON and ASCII text
are `Data`, a number is `U64`, an amount of money `U128`, and true and false are the numbers 1 and 0; several numbers in
one field are u64 big-endian, and `rates` has its bytes of G12. Each event must fit the AVM 500-byte aggregate limit, including its topic, event name, field names and values.

| `event_name` | emitted by | fields |
|---|---|---|
| `tee.release.added` | contract with the deployer and miner code | `snapshot_hash`, `module_release_id` (the releases come as `tee.release.admitted`) |
| `tee.release.retiring` | contract with the deployer and miner code | `release_id`, `retire_at` (the chain time at which the release leaves the admitted list, K3) |
| `tee.release.admitted` | contract with the deployer and miner code | `release_id`, `platform` (`snp`, `tdx` or `nitro`), `measurements_sha256` (the SHA-256 of the exact `measurements` bytes of that release's `admit`, K3); one event per admitted release |
| `tee.challenge` | verifier contract | `caller`, `nonce`, `expires_at` |
| `tee.verifier.times` | verifier contract | `challenge_s`, `registration_s` (its new values, V11) |
| `tee.code.selected` | verifier contracts, contract with the deployer and miner code, order contract, mining root contract | `selected_code_id`, `code_hash` (bytes32 each; successful native K4 selection and bound policy opening). |
| `tee.code.locked` | verifier contract, contract with the deployer and miner code, order contract, mining root contract | `selected_code_id` (32 bytes, the code that stays, K4) |
| `tee.verify.result` | verifier contract | `caller`, `code` (0 for a passed report) |
| `tee.collateral` | SNP or TDX verifier contract | `caller`, `cache_key`, `expires_at` (the entry of a `prepare_collateral`, V4) |
| `tee.verified` | verifier contract | `wallet`, `miner_pubkey`, `hw_identity` (SNP chip id, TDX PPID / platform id, empty for Nitro), `expires_at` (V5) |
| `tee.module.active` | deployment module's wallet | `module_pubkey`, `release_id`, `operator` (the module operator's account id), `nitro_epoch` (W3) ; historical single-key event only |
| `tee.module.active_v2` | canonical owner-mode module Wallet | `generation`, `module_pubkey`, `nitro_epoch`, `operator`, `release_id`, stable `wallet_id` (W3/V12) |
| `tee.machine` | seller wallet | `hw_identity`, `nitro_epoch` (the machine of a `deploy.order.success`, W6) |
| `tee.registration` | wallet | `wallet_pubkey`, `miner_pubkey`, `tls_spki_sha256`, `platform` (`snp` or `tdx`), `release_id`, `issued_at`, `expires_at` ; historical single-key event only |
| `tee.registration_v2` | wallet | stable `wallet_id`, `miner_pubkey`, `tls_spki_sha256`, `platform`, `release_id`, `issued_at`, `expires_at` |
| `tee.received` | wallet | `from` (the sender's address; 64 zero bytes for an external message), `amounts` (bytes: for each currency of the message its id, u32, and its amount, u128, little-endian; at most 16 in one event) (W2) |
| `tee.wallet.sent` | wallet | `nonce` (u64), `to`, `value` (one executed `send`, W1) |
| `tee.deal.ended` | wallet | `refunded` (u128), `stream` (full address); emitted after an authenticated `deal_ended` notification from the deal's stream |
| `tee.call.failed` | wallet | `to` (full address), `nonce` (original W1 ingress u64), `status` (native u64); method from exact original signed input, G11. |
| `deploy.order` | order contract | `order`, `wallet` (the seller wallet that placed it), `provider` (its number), `name` (its provider id, T §22), `release_id`, `price` |
| `deploy.result` | Nitro verifier contract | `order`, `wallet`, `operator`, `attempt`, `kind`, `step`, `code`, `machine_id_sha256`, `image_id_sha256`, `answer_sha256`, `failed_ids` (V10, T §22.6); one summary per attempt; a success ends the order |
| `deploy.success` | Nitro verifier contract | `order`, `wallet`, `operator`, `address` (V10, T §22.6); the seller's client opens the address box |
| `miner.order.hosting` | order contract | `hosting` (the new list of hosting providers, R1) |
| `tee.book.created` | spot order book | `model_hash` (bytes32), `model_name` (1–128 canonical ASCII bytes), `flags` (u64), on successful canonical Book Init (B13). |
| `tee.offer.stored` | spot order book | `seller_wallet`, `miner_pubkey`, `tls_spki_sha256`, `rates_sha256`, `provider`, `signed_at`, `expires_at`; provider is raw Data32 endpoint digest; the exact endpoint is in `tee.offer.endpoint` and the rates and text are in the numbered parts of `tee.offer.list` |
| `tee.offer.list` | spot order book | `data`, `part`, `parts`: `rates` and behind it the text of the offer, in numbered parts, in the call of its `tee.offer.stored` (B2) |
| `tee.offer.deleted` | spot order book | `seller_wallet`, `provider`, `signed_at`; provider is raw Data32 |
| `tee.stream.deployed` | spot order book | `terms` (the packed deal fields with provider digest and stream account id of B5; open full original endpoint from native S1 or retained original record) |
| `tee.stream.rates` | spot order book | `rates`, `stream`, `part`, `parts`: the price list that the deal keeps, in numbered parts, with each `tee.stream.deployed` (B5) |
| `tee.stream.handover` | stream contract | `enc`, `ciphertext`, `miner_sig` (S9); the stream is the event's address; the newest event of a deal holds its endpoint |
| `tee.stream.funded` | stream contract | `amount` (the deal money that came in; at `init`, without the handover fee) |
| `tee.stream.refunded` | stream contract | `amount` (the money of a `fund` that it sent back, S7) |
| `tee.stream.topped_up` | stream contract | no fields; emitted by `receive` after a valid empty JSON body; the incoming SHELL can cover execution and storage without changing deal accounting |
| `tee.stream.closing` | stream contract | `requested_at` (the time of this `close`, S5) |
| `tee.stream.empty_invoice` | stream contract | `last_activity` (u64, the time of the block that accepted the seller's empty bill, S3, S5) |
| `tee.request.closed` | spot order book | one report (B6), in order: `stream`, `seller_wallet`, `report_hash` (32 bytes), `count` (u64, number of rows), `amount`, `commission` (u128 each, actual seller payment and attached commercial commission) |
| `tee.stream.ended` | spot order book | `stream`, `seller_wallet`, `handover` (false when the deal ended without its endpoint handover, S5) |
| `tee.stream.failed` | spot order book | `stream`, `amount` (the stream contract that was not created and the money that came back, B5) |
| `tee.stream.reclaimed` | spot order book | `stream` (that money is paid out, B14) |
| `tee.wallet.boosts_dropped` | seller wallet | `stream`, `amount` (a work delivery that is lost because the wallet cannot pay the rent of the Boosts contract, W7) |
| `tee.boosts.paid` | Boosts contract | `stream`, `model_hash` and the `totals` of S10: `mining_epoch`, `input`, `cached`, `output`, `amount`, `commission`, `paid_n`, `refused_n` (M3) |
| `tee.params.tuning` | parameters contract | `tuning` (the new tuning values) |
| `tee.params.market` | parameters contract | `market` (the initial or new market values, N2, N4); internal event |
| `tee.params.book_code` | parameters contract | `selected_code_id`, `code_hash` (Data32 each); internal event (K4/N4) |

The event names `tee.policy`, `tee.book.delisted`, `tee.params.pair`, `tee.params.provider` and `tee.params.book` are not used and are never given to another event.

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
| 1001 | `unauthorized` | every contract | the sender or signer is not the one the rule admits, or the wallet still has an unresolved deployment order (W1) |
| 1002 | `malformed` | every contract | the body or a value is not of the form its rule fixes, or the stream contract called is an unused copy (S1) |
| 1003 | `not_active` | book, stream contract, wallet | the registration of the seller, or of the deployment module, is absent or expired |
| 1004 | `full` | verifier contracts, book, order contract, contract with the deployer and miner code, mining root, proposal, Boosts | no room in bounded native state, or checked proposal tally/counter/decision arithmetic cannot represent the result |
| 1005 | `not_ready` | book, proposal, Boosts, mining root, order contract, contract with the deployer and miner code | `sell` or `order` has no valid market snapshot (B13); a proposal is not yet due for finalization or is waiting for its original Root population callback. A vote authorization or required migration key is unavailable, or the same Boosts already has a reclaim in flight; Root reward parameters are absent, or Boosts has no authenticated Root reward-readiness snapshot for `paid` work (B §5) |
| 1006 | `closed` | stream contract, book, proposal, Boosts, mining root, order contract, contract with the deployer and miner code | the request number is used, the deal is done, it has no handover, or the book holds no money of a failed deploy for it; a Boosts purchase is closed, the ballot arrived at or after the proposal deadline, or the proposal result's application is pending or already confirmed |
| 1007 | `not_covered` | book, wallet, stream, mining root, proposal, Boosts, verifier contracts, order contract, contract with the deployer and miner code | the deal's money does not cover the fee and the worst-case request, or an offer's funds hold less than one handover fee (book); a separate required business funding obligation is not covered (wallet, W5); AVM alone checks ordinary signed-send affordability; a first handover's positive backing payout cannot fund the approved fixed outgoing funding of its `receive` (stream, S6); required proposal creation, population, result, vote/reclaim reply or Boosts operation funding is missing |
| 1101 | `no_challenge` | verifier contracts | no unused, unexpired challenge of this caller |
| 1103 | `bad_answer` | Nitro verifier contract | the deployment answer or its module fails V12 |
| 1200 + n | the `VerifyError` name | verifier contracts | the verification core refused with `VerifyError` number n (table below) |
| 1301 | `no_offer` | book | the offer for the named seller wallet and provider id is absent or expired |
| 1302 | `terms_changed` | book | the offer's rates differ from the order |
| 1303 | `bad_offer` | book | the miner's offer signature, its time or its slots are invalid (G10, B1), for example no slots without a stored offer |
| 1401 | `bad_cert` | stream contract | invalid signature, domain or row under S2 or S4 |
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
| 403 | `forbidden` | miner | a foreign tool calls `POST /v1/invoice` (T §10.8) |
| 404 | `not_found` | miner, seller program, module | no such method, profile, receipt, data, tool state, provider or release, or, at a recheck, no order of the module operator that delivered the machine (T §22) |
| 409 | `no_operator` | miner, module | the owner is not bound yet |
| 409 | `operator_set` | miner, module | an owner is already bound: a different binding, or an import into a bound instance (T §6.2) |
| 409 | `stale_seq` | miner, module | `seq` is not greater than `last_seq` |
| 409 | `stale_nonce` | miner, module | the recheck or import nonce is not the current one |
| 409 | `unsupported` | miner, module | the plugin does not support the operation, or the instance does not seal (T §6.1, §9.4) |
| 409 | `measurement_mismatch` | module | the machine's authenticated measurement or release is not the one that the module installs |
| 410 | `closed` | seller program | the request number is used, or the deal is closing or has no handover |
| 413 | `too_large` | miner, seller program, module | the body or request is larger than its limit |
| 422 | `model_not_enabled` | miner | the model is not in the profile |
| 422 | `rejected_by_plugin` | miner, module | the plugin rejected the request |
| 429 | `busy` | miner, seller program | the limit of concurrent requests is reached |
| 500 | `internal` | miner, module | a program error, including a plugin that breaks its rules |
| 502 | `provider_error` | miner, module | a connection or TLS error, a refusal by the provider or console, or a provider response with a `Content-Encoding` other than `identity` or a `Transfer-Encoding` other than `chunked` (T §10.6, step 7) |
| 502 | `policy_rejected` | module | the policy admits the host of none of a deployment attempt's machines (T §22.2) |
| 502 | `peer_error` | miner | in a handoff, the other instance did not answer or answered wrongly (T §6.2) |
| 503 | `not_ready` | miner, seller program, module | not ready yet: no session, or the seller's clock, registration, event view, state store or terminal-record retention, or no policy body, or a handover before the seller has applied the current configuration (T §6.1, §9.3, §10.11, §15) |
| 503 | `attestation_unavailable` | miner, module | the attestation source did not respond or returned an error |
| 504 | `provider_timeout` | miner, module | the provider or console did not respond in time |

**Terminal stream errors** (T §10.6 step 11) use the names `ended_by_seller` (the seller program ended the request), `provider_error` and
`decode_error` (a decoder error) in the stream's error event.

**Deployment answers** (T §22.6) carry as `code` one of `not_found`, `not_ready`, `bad_secret`,
`rejected_by_plugin`, `provider_error`, `provider_timeout`, `measurement_mismatch`, `policy_rejected`, `internal`, with the meanings
above, the more exact reasons `provider_refused_` with the console's HTTP status, `provider_rejected_` with the status of a refusal that
repeating cannot cure (D4), `provider_answer_` with eight hex digits that tell one unfit answer of the console from another, `guest_switched_off` (the machine was off after its
start) and `evidence_refused` (the guest's evidence does not hold), or `restarted`: the module was interrupted during this attempt and answers it after its restart.

**Other numbered fields** are not error codes and share no field with them: the TMU5 certificate status (1 answer,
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
6. When the market already runs a release, the whole update follows U2.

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

The deployment module registers through the Nitro verifier contract. For a fresh account-owned module Wallet, the
module operator named by the signed owner binding is its immutable full owner (the GOSH EMAV2 account for the
GOSH-operated module). The operator authorizes the enclave's actual operational key through its existing owner
quorum and funds the module Wallet. The Wallet itself sends both calls 3 and 5 using W1 and the current key; call 5
includes the existing V2 stable Wallet identity and current authority proof. The verifier sends `verified` back to
that same Wallet, which keeps the registration (W3). The operator remains the business identity and the Order
contract is still derived from its account, not from the submitting Wallet. Fresh module registration requires that
V2 route; historical single-key events are readable only. The registration has no lifetime and is not renewed merely with time; it counts until a critical `nitro` change raises
`nitro_epoch` (V8). Fresh work under a newly set operational key requires fresh V2 attestation.

### 4.3 An open Book takes offers

1. The owner provisions the chosen provider endpoint and their own credential through T §9.4 and chooses discovered models, prices and desired deal slots in seller/config. No multisig/provider/model approval.
2. The seller computes the canonical K1 Book for the exact API model and the flags of its price list (G3). When absent, fund only the native Init and required storage/execution under G6 and deploy with the seller's key (P7); verify successful canonical Init. No membership message or listing query.
3. For each usable selected model/endpoint with actual P8 reserved capacity, the measured miner verifies the actual TLS endpoint, signs the G10 offer including its exact URL and the seller's rates, and the wallet sends sell with W4 registration. The Book verifies, stores and exposes the readable endpoint and its signed offer; renew/withdraw under P8. Buyer chooses endpoints independently.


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
    S->>SW: signed answer-only list (P12)
    SW->>D: invoice with the wallet's registration
    D->>SW: payment for the tokens used
    D->>B: list of results with the commission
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
9. At P12 the seller wallet sends the signed list of answers including request 1 with its registration (call 13). A refusal goes in a separate list so that a buyer filing it first cannot invalidate this invoice.
10. The stream contract pays the seller wallet for the tokens used and sends the commission with `closed` to the
   book (call 15, S3). The rest of the money stays in the deal for the next requests.
11. The buyer client reads the rows of the report in `tee.request.rows` and counts each result (B6, C1).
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
    S->>SW: signed refusal-only list (P12)
    SW->>D: invoice with registration
    C->>D: refusal through the buyer wallet (C5)
    D->>B: first accepted result for n
    Note over D: nothing is paid, the money stays in the deal
```

1. The seller cannot serve request `n`, for example because the provider rejects its body.
2. It answers with an error and a refusal certificate signed in its TEE.
3. The seller includes the refusal in a list of refusals only (#13, P12). The buyer sends it separately (#14, C5).
4. The stream records the first, pays nothing for it and reports it to the book (S2–S4, B6). If #14 wins and the seller gets `closed`, P12 sends the other unused refusals again. The answer list proceeds independently.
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
    Note over S1,D1: first close and each later result trigger P12
```

1. Before the first token of request `n`, the seller serving the first offer answers `429` or fails: a 5xx error, a setup error, no
   connection, or a connection that breaks (C4).
2. The buyer client at once chooses again (C1), excluding only the first offer's (seller wallet, provider id).
   The next offer may have the same seller wallet and a different provider id. The buyer client orders a deal
   at the selected offer's prices and on its other terms (C2) and sends the same request as request 1 when
   the deal is checked and its endpoint decrypted. Later requests of the session go to deal 2.
3. In the background, the buyer client closes deal 1 (C6). Deal 1 still
   accepts invoices after this `close` (S5), so G7 decides whether the seller of deal 1
   is paid for request `n`; the rest of deal 1's money returns to the buyer wallet with the seller's last bill.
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
    Note over D: tee.stream.closing, invoices and refusals still accepted
    Note over S: sees the closing event and admits no new request of the deal
    Note over S: lets the running answers end and bills them
    S->>D: last bill, through the seller wallet
    D->>B: deal ended
    Note over D,BW: settles original buyer and seller entitlements under S5/S9
```

1. The buyer closes a deal at any time: the buyer client closes it on a move (4.6), when the buyer closes the
   session, and once the deal is finished: no answer runs and the seller has sent it no message for more than 20 minutes. The
   seller program ends such a deal in the same way (P15). The buyer's next request then orders a new deal by itself
   (C7). The buyer client sends its
   closes in the background (C6).
2. The first `close` stops the deal and emits `tee.stream.closing`. The seller program admits no new request of the
   deal once it sees this event (P10). The stream contract still accepts invoices and refusals, so every
   running answer is paid when it ends (G7).
3. The seller's last bill ends the deal; when the seller was silent for more than 20 minutes, a `close` from anyone does (S5): the stream contract settles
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
    S->>SW: signed list including this answer (P12)
    SW->>D: invoice with the wallet's registration
    D->>SW: payment for the tokens used
    D->>B: list of results with the commission
    Note over C,D: in the background, when free money cannot cover one request and is below the opening target
    C->>BW: signed next
    BW->>B: next with the top-up
    B->>D: fund with the whole top-up
```

1. The application sends the next call of the same session. The buyer client maps it to the open deal of
   that session key (C7) and gives it the deal's next request number `n` (C8).
2. It sends the request to the deal's seller at once (C3); no message goes to the chain first.
3. The request then goes as in 4.4, steps 4 to 11, using the prices stored in the deal (S1, S3). Money left after a paid request stays in the deal.
4. In the background, when free money cannot cover one G3 request, the buyer client restores any shortfall
   up to the C2 target with `next` (call 20, C10). The book forwards all of it
   to the same stream contract with `fund` (call 21, S7).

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

**Native reserves and finality (binding owner clarifications 2026-12-12 and 2026-12-14).** Existing SDK interfaces suffice for the base backend. No generic durable receipt-by-hash, per-operation attribution of native fees/returns, atomic common account/event cut or route-price oracle is a DEX.DO requirement or release gate. Observe only the finalized business fact needed, through the existing state/event/callback mechanism; finality belongs to AVM. Fund wallets sufficiently with ordinary receive and use the approved fixed funding/fee amounts for real operations (G6). Do not calculate native fees to the smallest unit or replicate runtime routing, affordability, execution, storage, finality, retry or refund logic. Attach the documented sufficient receiver reserve. AVM selects the actual route and must preserve and settle the reserve under G6. Do not classify fee routes by DApp ID, incoming FUEL, or predicted topology. No invented contingency reserve, balance credit, new callback/acknowledgement protocol, or fee ledger. Preserve commercial amounts, custody, policy, authorized operation identities and the actual business checks. A separately demonstrated AVM defect can be reported to its owners, but no speculative interface request blocks the base backend.

Rule ids are stable across revisions; a rule cited elsewhere keeps its id.

### 5.1 Shared rules

Every contract and program applies these shared rules wherever it uses the value they define; they act in all scenarios of section 4.

- **G1.** Gives every request one unique `context`, so a certificate can only pay the request it was made for, at most once; the seller program and the stream contract use it (scenarios 4.4 and 4.8). A deal serves many requests, so the context is derived from the stream address and the request number `n`: `context = SHA-256("tee-market/v1/context" ‖ 0x00 ‖ stream address (64 bytes) ‖ u64be(n))`.
- **G2.** Proves that an inference request comes from the buyer who ordered the deal; the seller program checks it before it admits the request (scenarios 4.4 and 4.8). Request signature, the same for every request of the deal: `sig = Ed25519(buyer key, SHA-256("tee-market/v1/request" ‖ 0x00 ‖
  stream address))`; the buyer key is the one-time key whose public part (`buyer_pubkey`) is in the
  order. The seller program checks it, never a contract.
- **G3.** Fixes how much an inference request costs and the most it can cost, so the buyer can bring enough money and the seller is always covered; the buyer client, the book and the stream contract use it (scenarios 4.4 and 4.6). The seller states its `rates` in the offer: the SHA-256 of the offer's text and one or more lines. A line is `kind`,
  `size`, `variant`, `up_to` and `price`, a u64 number of SHELL base units per 1,000,000 units of the kind. The Book
  accepts the kinds 0 to 25, the sizes and the variants of the tables below, and the pricing methods 0 to 7; it refuses
  every other number, `malformed`. The lines increase strictly by (`kind`, `size`, `variant`, `up_to`); at the same
  `up_to` the price of cached input is not above that of input.

  | Kind | Counts | Unit | Side |
  |---|---|---|---|
  | 0 | input tokens without a line of their own | token | input |
  | 1; 2; 3 | input read from the cache; written to it for the short time; for the long time | token | input |
  | 4 | output tokens without a line of their own | token | result |
  | 5 | reasoning | token | result |
  | 6; 7 | picture in; the same from the cache | token | input |
  | 8; 9 | sound in; the same from the cache | token | input |
  | 10; 11 | film in; the same from the cache | token | input |
  | 12; 13; 14 | picture out; sound out; film out | token | result |
  | 15; 16 | picture out; picture in | picture | result; input |
  | 17; 18 | film out; film in | ms of film | result; input |
  | 19; 20 | sound out; sound in | ms of sound | result; input |
  | 21 | characters in | character | input |
  | 22 | film out by its area | megapixel x ms | result |
  | 23 | run time | ms of computing | result |
  | 24; 25 | request; call of a tool | request | extra |

  Sizes of the kinds 14, 17, 18 and 22: 1 = 360p, 2 = 480p, 3 = 720p, 4 = 768p, 5 = 1080p, 6 = 2K, 7 = 4K, 8 = 4K HDR;
  of kind 15: 1 = 0.5K, 2 = 1K, 3 = 1K not square, 4 = 2K, 5 = 4K. Variants of the kinds 14, 17, 18 and 22: 1 = with
  sound, 2 = silent, 3 = with reference, 4 = from film, 5 = low, 6 = high, 7 = low with reference, 8 = high with
  reference, 9 = precise, 10 = creative; of kind 15: 1 = low, 2 = medium, 3 = high. 0 is every size or variant without a
  line of its own; every other kind has only 0.
  The pricing method is the `flags` of the Book: 0 tokens, 1 pictures, 2 film time, 3 sound time, 4 characters, 5 film
  area, 6 run time, 7 requests. It is the unit of the result lines with a price above 0, which have one unit, else the Book
  refuses the offer; without such a line the lowest method among the input lines with a price above 0; without these 7. If
  every price is 0 the same steps take all lines, and the lowest method counts among several.
  The length of a request selects `up_to`. In a Book of tokens it is all its input tokens, in the Book of requests 1. In
  every other Book it is the count of its result lines in the unit of the method; if the request has no such line, the
  count of its input lines in that unit. A count takes the lines of its kind, size and variant, else those with variant 0,
  else with size 0, else with both 0, else for tokens those of kind 0 (input) or 4 (result); of these the first one whose
  `up_to` is at least the length, or the last one. Without a line the seller does not sell the request. The offered
  context length, the `context_length` of every rule, is the largest `up_to` of the token lines.
  The count of a line in a certificate is a u32 number of the units of its kind. Amount:
  `floor(sum(count x price) / 1,000,000)` in u128 over the used lines.
  The deposit of an order is the price of 1,000,000 tokens at the highest price of the token lines; without a token line
  there is no deposit and the buyer brings the price of the request.
  The seller reserves for a request the most it can cost: the parts that the request states itself, such as pictures,
  seconds or characters, at their lines, and for its tokens, with the context length `L` and the `max_tokens` `m` of the
  body (`m = L` without it, and if the body also sets `max_completion_tokens` to a value other than null), the largest
  cost of an input of `i` and an output of `min(m, L - i)` tokens at the dearest input and result lines that this length
  selects, rounded up. The miner certifies the counts, so everybody can count the amount again from the authenticated `tee.request.rows`
  parts (B6) and the deal's `tee.stream.rates`. The prices are the seller's own statement: the market fixes none of them.
  No contract reads the text. It is a JSON object: `op`, the paths of the operations under the provider's URL;
  `cache_s`, the seconds for which a short and a long cache write live; `lines`, for each line in the order of the list
  where its count stands; `job`, how the result is fetched that the provider makes after its first answer; and `can`,
  what the model can do, for the buyer's choice. A count stands at JSON pointers in the provider's `answer` or in the
  `request`, or is the number of `characters` of a text of the request, or is the documented number `else`; `scale` is the
  units of the line in one unit of the source, `least` the least count that the provider bills, and `when` the members of
  the request for which the line applies. A line without a statement is counted in the usual way of its kind (T §11.3). A
  member that a reader does not know is ignored. A written token counts as long only if the provider's own lifetime for
  it is equal to the long time of `cache_s` (T §11.2, rule 7), so a wrong time earns the seller no long price.
- **G4.** Fixes the format of the miner's signed result and of the deal result that the book reports; every contract that checks a certificate relies on it (scenarios 4.4 and 4.5). A TMU5 certificate has a preimage of 113 bytes and 6 for each used line, and a 64-byte signature. Check
  `Ed25519(miner_pubkey, SHA-256(preimage))` for #14.
  For #13 verify one Ed25519 signature with the S1 miner key on SHA-256(ASCII `tee-market/v1/invoice` ‖ 0x00 ‖ G1 stream address[64] ‖ S1 `model_hash`[32] ‖ exact G12 list).
- **G5.** Bounds every offer and deal in time, so no money stays locked for long; the book, the stream contract and the seller program apply it (scenarios 4.4, 4.7 and 4.8). Times, all data of the contracts that apply them, with the starting values of §6: an offer lives until its exact G10 signed expiry, no later than the current Book lifetime (20,000 s initially) from signing and registration/qualified authority cutoff (B1/B2). After the first `close` of a deal the seller program lets the running answers end, bills them and sends its last bill, which returns the rest to the buyer at once (P15, S5). The contract counts no time after a `close`. The one and only timeout of a deal is the seller's silence: more than 1,200 s after his last message anyone may end it (S5). While one answer runs longer than that, the seller sends the contract a short message that he works, the empty bill of S2 (P15), so an answer always runs to its end and is paid. A deal in which no answer runs is not kept open by messages: more than 1,200 s after the seller's last message it is finished, the seller program (P15), the buyer client (C6) or anyone ends it with `close` (S5), and the rest returns to the buyer.
- **G6.** Fund the required native effects under the selected AVM profile using the approved fixed operation funding, tariffs and measured receiver reserves. The sender supplies a sufficient reserve for every outbound that may be paid, including a same-DApp outbound after a possible future split. AVM alone selects whether the actual route is free or paid, independently of whether a receiver reserve was supplied. Do not classify a route using DApp identity, incoming FUEL or a projected split, recompute actual delivery charges, or duplicate the VM's balance/fee checks. Use actual native balance and required commercial custody to choose business amounts, with the fixed applicable outgoing funding; do not build a native fee or refund ledger. GOSH funds its shared accounts (K2), sellers fund their Books (P7), each wallet owner funds the wallet, and deal money/commission cover their specified obligations. Anyone can top up by ordinary receive. It is permitted to fund an operating or test wallet sufficiently in advance; no exact-cost wallet prefunding or per-operation fee attribution is required. Native execution/storage charges remain AVM's responsibility. G11 specifies when to request a native callback. Fixed transparent tariffs for real operations need not equal actual native gas; count them once, never as a refundable deposit or a second charge. Preserve the actual payer, recipient and commercial amount; do not use someone else's protected principal as general fee funding. The minimum balance of G8 is the only independent reserve. S8.4 narrowly specifies parameterized seller-funded native storage for a CLOSED Sandbox Order needing release; it is not a commercial tariff or general reserve.

  AVM must preserve and back any explicitly supplied receiver reserve exactly once at commit, even if the route is local at that point. A split after commit must leave a valid and sufficiently funded message deliverable, including a valid K1 deploy. See Vote §§3–4 for the custody operations that rely on this guarantee. Owner decision on reserve preservation (AVM design record 3663, comment 7705319401).

  On successful free execution, AVM must credit the entire reserve once to the receiver as ordinary SHELL. On successful paid execution, AVM must deduct only the actual native charges applicable to the reserve and credit the entire remainder the same way. Any amount credited to the receiver is excluded from a callback refund to the sender. Native failures, refusals and failed deploys follow their existing native charge and return rules. Owner decision on successful execution (AVM design record 3664, comment 7705320557).

  **Reserve on a local route.** The runtime keeps a receiver reserve also on a local-free route and debits it from the sender once. After a success the receiver gets the unused part, and a callback brings none of it to the sender.

  For AVM1.2 each fixed native paid delivery and callback is 1 SHELL (10^9 base units). Receiver FUEL reserves are separate, fractional base-unit values rounded up to 0.1 SHELL from measured supported ordinary requirements. The generic `MINING_FUEL` is 2 SHELL and `MINING_ROUTE` is 3 SHELL; `BOOSTS_ROUTE` equals `MINING_ROUTE`. Automatic paid work and credit use the dedicated `BOOSTS_PAID_FUEL` and `BOOSTS_CREDIT_FUEL` reserves; Root tap, reward, join and membership transitions, and Book eligibility use their dedicated named reserves and derived routes. See the current executable constants and AVM12 funding table. Original native callbacks use the prepaid `CALLBACK_FEE` under G11. Native funding is separate from attached value and fixed tariffs.

  Fixed tariffs (G6). Include each applicable tariff once in the published attachment for the operation or actual answer. Where a fixed attachment already includes the tariff, do not add it again. A tap_reward call carries one 0.01 SHELL attachment, which also funds the reply when the call emits one. The ROOT_FEE and ROOT_REPLY names do not add a second tariff to that attachment. Keep each tariff identifiable apart from the operation’s commercial principal and native funding. 1 SHELL = 10^9 base units.

  | Tariff | Amount | Kept by | Charged on |
  |---|---|---|---|
  | `BOOK_FEE` | 10,000,000 (0.01 SHELL) | Book | `market.sell`, `market.withdraw`, `market.order`, `market.next`, `market.reclaim`, `book.eligibility_sync` |
  | `CALL_FEE` | 10,000,000 (0.01 SHELL) | each verifier contract | `tee.challenge`, `tee.verify`, `tee.deploy_answer_v2` (Nitro only), `tee.prepare_collateral` (V4 specifies the fixed standard attachment and the cache-hit minimum) |
  | `ROOT_FEE` | 10,000,000 (0.01 SHELL) | mining root | `get_tap`, `level_transition`, `tap_reward`, `mining_root.vote_population`, `mining_root.vote_decided` |
  | `ROOT_REPLY` | 10,000,000 (0.01 SHELL) per answer | mining root | each reply to `tap_reward`, `idle` or `mining_root.vote_population`, and each page of `eligibility_list` |
  | `ROOT_REPLY` | 10,000,000 (0.01 SHELL) per answer | settling Boosts (forwarded by the mining proposal contract) | each reply to `mining_vote.vote` or `mining_vote.reclaim` |
  | `PROPOSAL_CREATION_FEE` | 1,000,000,000,000 (1,000 SHELL), nonrefundable | mining root (500 SHELL before outgoing costs) and mining proposal contract (500 SHELL with its deploy) | `mining_root.propose`, once per created proposal |

  Opening commits the initiator's recognized NACKL from their canonical Boosts as the child's first ballot. Boosts supplies fixed `BOOSTS_ROUTE` funding and the prepaid native failure callback for its Root request, in addition to the creation fee. Root funds native deploy delivery and any surplus payment from its 500 SHELL share. The other 500 SHELL accompanies the deploy for native Init, execution and storage. Only excess SHELL returns to the canonical Wallet. Native code publication is funded separately.

  The caller of `mining_vote.finalize` attaches `VOTE_FINALIZE_FUNDING` = `2 * ROOT_FEE + ROOT_REPLY + 2 * MINING_ROUTE + 2 * CALLBACK_FEE` (8.03 SHELL). The current per-provider market uses its existing measured route classes (`PROVIDER_FINALIZE_FUNDING`, 46.03 SHELL gross). For owner-approved explicit early YES approval, attach only the existing decision route, Root fee and its native callback (`PROVIDER_EARLY_FINALIZE_FUNDING`, 38.01 SHELL at the current delivery rate); the Wallet's native Root locked-electorate read is a precheck, and Root rechecks its actual current custody atomically. No automatic ballot cost, no new fee, and no separate population request for that successful early path. The original population request attaches `ROOT_FEE + ROOT_REPLY`, funds one `MINING_ROUTE` and requests a prepaid native callback carrying the population answer. The child keeps `ROOT_FEE + MINING_ROUTE` for dispatching its decision. Its operating funds pay the native callback fees for the request and decision. A definitive native refusal of the result permits an explicit dispatch of the same stored result using actual returned or operating funds. A result that has never been sent can also be explicitly dispatched from those funds. Both paths reuse the original population and finalization attachment (Vote §3). Boosts supplies `BOOSTS_ROUTE`, `ROOT_REPLY` for the child's answer and the original native callback fee for each outbound vote or reclaim.

  The standard `tee.prepare_collateral` client attaches fixed `VERIFIER_PREPARE_VALUE` = 100 SHELL (100,000,000,000 base units) as the total attached value, including `CALL_FEE` once. V4 specifies the `CALL_FEE`-only minimum for an authenticated active cache hit and accounts for native storage separately.
- **G7.** Says when a seller is paid after the buyer moves to another offer, so neither side loses money unfairly; the buyer client, the seller program and the stream contract apply it (scenarios 4.6 and 4.7). The switch rule. A move to another offer happens only before the first token, on the errors of C4. The buyer client
  orders a deal from the new offer (C4) and closes the old deal, and the move counts as a buyer disconnection (O §8.1, item 5): a seller
  that still certifies its result for the request it admitted is paid for the usage its provider reported, because
  the old deal accepts invoices after its first `close` until it is ended (S5). An attempt that ended with a refusal,
  or a broken connection without a certificate is not paid. After the first token there is never a
  move.
- **G8.** **Minimum balance.** The balance of an active account of the market must never be below 1 SHELL (1,000,000,000 base units), a fixed amount that is never calculated from bytes, time or gas. If an active account falls below it, the wallet of its owner tops it up to 2 SHELL at once; the owner of a deal is its buyer. A new account is opened with 2 SHELL, because storage rent lowers a balance continuously. No event tells of that rent, so the program of the owner reads the balances of its accounts from the Block Manager every 300 s; this read refuses nothing to anybody. Buyer funds order/next through the Book. For each admitted request the business amount at risk is the G3 maximum token payment and its commission, frozen in S1; commission per paid answer is ceil(pay × commission_bp / 10000), capped by S3. Use only explicit G6 native execution/storage funding; epoch work is charged only for its actual native effect, not on every request. Free money is the authenticated native usable balance less actual third-party business amounts and distinct admitted but not yet settled work not already debited. Use the fixed G6 funding for actual proposed operations; native fees are not recalculated per request. The deal funds the actual native receiver reserve and delivery for the required `market.closed` per accepted list or buyer refusal before allocating the seller payment and commission; neither invoice nor refusal carries extra SHELL from its caller. For an explicit S5 close, its initiator attaches only the shortfall of the mandatory Book end notice, both Wallet deal-ended notices and any accumulated paid S10 report, after using the existing usable deal balance. No paid work means no work report. Keep the final-close funding available. At each finalized read use the actual balance; no synthetic per-request rent, repeated funding charge or forecast debit ledger. Buyer and seller use the same calculation in background reads; no chain read in the token path. Fund the actual Init, current stored state and required outgoing effects under G6, including the approved fixed operation attachments where applicable. Keep the original seller-funded slot backing under B1/B5/S1/S9 as actual commercial custody, return unused backing under S9, or protect buyer principal first on no handover under S5. Insufficient actual funding refuses the unaffordable transition under AVM; the owner may fund by ordinary receive. Beside the minimum balance, no hypothetical future failure justifies extra principal, reserve or settlement protocol. Transparent owner-approved fixed tariffs and funding amounts for real operations are permitted and need not equal exact per-operation gas. Keep these disclosed amounts distinct from commercial principal and native charges; do not charge for a nonexistent effect, charge twice, or add a fee-credit ledger. Reserve each distinct running or unresolved request once at its maximum with commission. The seller replaces this by the certified capped due with commission on completion. The buyer keeps the bound until verified. Count actual report and payout funding once per known group, independently possible effects until grouped. Release on finalized Stream acceptance even if B6 fails, definitive impossibility of settlement or deal end.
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
- **G10.** Makes every offer the TEE's own statement, so a seller cannot publish through its wallet rates or a
  provider that its seller program did not send; the miner signs it (T §10.10), the
  book checks it (B1) and the buyer client checks the stored terms against the authenticated event and its parts (C1) (scenario 4.3). Offer
  signature: `offer_sig = Ed25519(miner key, SHA-256(preimage))`.
    Endpoint-market ordinary preimage = ASCII("tee-market/v5/offer") ‖ 0x00 ‖ book address[64] ‖ wallet_pubkey[32] ‖ `rates` (G12) ‖ u8(len) ‖ canonical provider endpoint ASCII (T §4, 1..255 bytes) ‖ u32be(add_slots) ‖ u128be(slot_backing) ‖ u64be(expires_at) ‖ u64be(boost_previous_signed_at) ‖ u64be(boost_through) ‖ u64be(signed_at). Strict registered miner signature over SHA-256(preimage). Before signing the measured core verifies exact endpoint, actual successful TLS/qualified model and the canonical K1 Book for that model through the existing measured seller boundary; the seller reserves P8 capacity. The signature commits the readable URL, not a seller-chosen ID, certificate blob or separate host label. The Book validates its canonical syntax and derives provider id = SHA-256(exact URL ASCII bytes), stores the exact URL and compares the full URL on any digest match; never accept a conflicting opening. TLS certificate renewal does not change endpoint identity. X6 uses v5/tee-offer and its existing evidence suffix; a normal TLS endpoint is not a TEE claim. Both Boost fields zero means no completed interval; otherwise B §2. The signature domains `tee-market/v1/offer`, `tee-market/v2/offer` and `tee-market/v3/offer` are not used.
- **G11.** Native callback outcome identifies the exact original effect, not merely a method or amount. A refusal returns native status §3.2; its callback has an empty body, authenticated source, original handler and cause_msg_hash assigned by the VM after emission. Under W1, the wallet requests the existing native callback for `miner.order.order` or `boosts.buy`, or when the original signed `fuel` is nonzero. Evaluate the signed `fuel` before applying any W1 reserve override. Use the original nonzero ingress nonce as handler (#44). Ordinary payments require no generic result callback or application receipt. Boosts accrued rent accompanies an actual Wallet-to-Boosts business or counts message under W7/B §5; there is no separate rent-only receive. A native refusal leaves actual rent already collected paid and returns the remaining value under native rules; it does not rewind the committed wallet rent clock. The runtime authenticates that original handler/source. When an authenticated refusal callback executes, emit tee.call.failed{to,nonce,status} (172 aggregate bytes: 64 topic + 15 name + 13 field names + 80 values); readers obtain original method/business identity from the exact signed W1 execution. Do not retain a separate method-only callback ledger. Success of a business transition is established by the relevant finalized native state/event or required native callback, not absence of failure. A program gives each call the measured receiver reserve of its method. Where the need grows with the state or the body, it computes the reserve by the formula in [AVM 1.2 funding](../contracts/AVM12_FUNDING.md). After the refusal of a call with the native status 31 this reserve was too small, which is an error of the release: the program does not send the call again. It reports the method and the amount and goes on with its other work. The rows of a refused bill stay in its state, and the next start sends the bill once. No universal receipt-by-hash is required.
   After a success the unused reserve belongs to the receiver (G6); a success callback returns none of it to the sender.

   Use the actual required native callback charge and validated receiver reserve of the selected SDK/runtime for operations that require an outcome, including deploys and necessary old-interface compatibility. Authenticate the original recipient, handler and native cause; do not infer an outcome from an amount or arrival order. Ordinary native receive payments add no application payment receipt, confirmation handshake, debt ledger or retry protocol.

- **G12.** Fixes the bytes of every call, so that all contracts and programs agree on them; every contract applies it to
  every call. The body of a call is one ABI `bytes` value: its length (u32) and its bytes; only `deploy_answer` has 72
  bytes before it (V10), and the body of `wallet.receive` is not read (W2). A body of another form is `malformed`. So no body begins with `ACDP`, the mark of a deploy
  (AVM `avm-contracts.md`), whatever address or number it carries. The calls of V10, N5, R5 and S9, `receive` and `lock_code`
  hold a JSON object, the last two an empty one. Every object in an incoming JSON call, recursively including objects in arrays, has strictly increasing field names compared lexically by their decoded UTF-8 bytes. Escaping does not change a name's identity or order. Duplicate names are refused, including differently escaped spellings of the same name. Require the exact method schema: sorting does not authorize an unknown, missing or extra field. Array element order and binary field encodings remain unchanged. The calls below hold their fields in this order, without names, separators or
  padding. Integers are little-endian; an address is its 64 bytes `dapp_id ‖ account_id`; keys, hashes, signatures and
   certificates are their bytes; a value marked * has its byte length (u32) before it. In endpoint-market sell and reclaim `provider` is the canonical HTTPS URL ASCII of T §4 (1..255 bytes); in withdraw/order it is exactly 32 raw digest bytes (length prefix exactly 32). S1 stores the full URL using u8 length. In compact offer/deploy events the provider reference is the derived raw digest, not a URL; obtain the exact URL from `tee.offer.endpoint`, the state of the Book or the state of the stream account. All widths, URL canonical syntax, exact trailing bytes and digest equality are checked. Host/deployment provider fields are unchanged.


  | Call | Method | Fields |
  |---|---|---|
  | `add` (#1) | `code_store.add` | `snapshot_hash`, `module_release_id`, the module's `measurements`*, the number of miner releases (u32) and for each its `platform` (u8), `release_id` and `measurements`*, then `csp_ids`* (the JSON list), then the number of `adapter_digests` (u32) and each of them (the module's measured adapter digests, each the 32-byte SHA-256 of the exact adapter artifact bytes, unique and byte-sorted) |
  | `retire` (#38) | `code_store.retire` | `release_id`, `retire_at` (u64) |
  | `sell` (#9) | `market.sell` | `wallet_pubkey`, `registration`, `rates`, `provider`* (exact endpoint), `text`* (the bytes whose SHA-256 is in `rates`), `add_slots` (u32), `slot_backing` (u128), `expires_at`, `boost_previous_signed_at`, `boost_through`, `signed_at` (u64 each), `offer_sig` |
  | `withdraw` (#10) | `market.withdraw` | `provider`* (Data32 endpoint digest) |
  | `order` (#11) | `market.order` | `seller_wallet`, `provider`* (Data32 endpoint digest), `buyer_pubkey`, `buyer_box_pubkey`, `rates` |
  | `invoice` (#13) | `stream.invoice` | `registration`, `list`, `signature` (64 bytes) (G4) |
  | `refusal` (#14) | `stream.refusal` | `n` (u64), `cert` |
  | `closed` (#15) | `market.closed` | `report_hash` (32 bytes, SHA-256 of the received #13 or #14 body without the outer u32), `amount` (u128), `commission_bp` (u32), `list`, `seller_wallet`, S1 `rates`, `provider_id` (SHA-256 of S1 endpoint, 32 bytes) |
  | `paid` (#16) | `wallet.paid` | `model_hash`, `model_name` (fixed 128 bytes), `flags` (u64), `totals`, `provider_id` (as in `closed`) |
  | `close` (#17) | `stream.close` | none, zero bytes |
  | `send` (#18) | `wallet.send` | `to`, `method` (u64, the method id), the number of currencies in `value` (u32) and for each its id (u32) and amount (u128), `fuel` (u128), `body`* |
  | `next` (#20) | `market.next` | `stream` |
  | `fund` (#21) | `stream.fund` | `payer` |
  | `ended` (#22) | `market.ended` | `handover` (u8, 0 or 1), `seller_wallet` |
  | `reclaim` (#42) | `market.reclaim` | `counter` (u64), `model_hash`, `model_name` (fixed 128 bytes), `buyer_wallet`, `buyer_pubkey`, `buyer_box_pubkey`, `seller_wallet`, `miner_pubkey`, `tls_spki_sha256`, `rates`, `provider`* (exact endpoint), `commission_bp` (u32), `deal_money` (u128), `handover_backing` (u128) |
  | `boosts.paid` (#43) | `boosts.paid` | `stream`, `model_hash`, `wallet_key`, `totals`, `provider_id` (as in `closed`) |

  `registration` is `miner_pubkey`, `tls_spki_sha256`, `platform` (u8: 1 TDX, 2 SNP, as in `add`), `release_id`,
  `issued_at` and `expires_at` (u64 each), 113 bytes; `rates` is `text_sha256` (32 bytes), the number of lines (u16) and for each line
  `kind`, `size`, `variant` (u8 each), `up_to` (u32) and `price` (u64), all big-endian: 34 bytes and 15 for each line,
  the same bytes in the signature of G10, in the calls, in S1 and in the events. A `list` is `count` (u16, 1 to 1,024) followed by that many rows in signature order.
  Each row is `n` (u64le) followed by the TMU5 preimage from byte 100 on verbatim (T §12.3, big-endian), 21 bytes and 6 for each used line; `totals` is `epoch` (u32), `input`,
  `cached`, `output` (u64 each), `amount`, `commission` (u128 each), `paid_n` and `refused_n` (u32 each), 68 bytes; `cert` is the
  preimage and the signature of T §12.3, the rest of the body. A method id is the one that the AVM SDK builder derives from the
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
- **Which events it emits:** `tee.release.added`, `tee.release.admitted`, `tee.release.retiring`, `tee.code.selected` and `tee.code.locked`.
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
  | mining proposal contract | GOSH DApp | the mining root's account id | the proposal ID (u64 little-endian) | market package IDs (352 bytes), Root account field (32 bytes, zero for fresh unanchored; exact retained Root for anchored), G12 endpoint bytes, action (u8), closing chain time (u32 little-endian), and the initial ballot option (native request ID u64, stable Wallet ID 32 bytes, choice u8 and committed amount u128 in base units; Vote §3) |
  | mamaboard catalog contract | GOSH DApp | GOSH DApp id | `"mamaboard_catalog"` | package ids |
  | order contract of a module operator | GOSH DApp | the module operator's account id | `"miner.order"` | package ids |
  | spot order book | the book's DApp (its own address) | GOSH DApp id | `"market.book" ‖ model_name ‖ u64be(flags)` | package ids |
  | stream contract | the DApp of its book | the book's account id | the book's order counter (u64 little-endian) | its terms (S1) |
  | wallet | the user's DApp (its own address) | GOSH DApp id | its stable Wallet ID in account-owned mode; its key in the legacy form | package ids |
  | Boosts contract of a wallet | the wallet's DApp | the wallet's account id | `"market.boosts"` | the address of the mining root contract followed by the address of the mamaboard catalog contract (128 bytes, each `dapp_id ‖ account_id`) |

  A Book is unique per (model, flags): model_hash = SHA-256(exact provider API model name ASCII, T §4); "market.book" is the existing salt prefix. The name is 1–128 visible ASCII bytes, unmodified and without padding in the salt. A longer model name is cut to its first 128 bytes, without a part of a character, in the Book and in every program, and the request to the provider carries the whole name. A miner does not offer models that have the same name after the cut. Anyone may deploy the canonical measured-compatible Book for a valid model name. No Parameters model listing.


  Who deploys what. Each DApp's id is the `account_id` of the contract whose external deploy created it:

  | Who | Deploys | Message | Into DApp |
  |---|---|---|---|
  | GOSH, with its key | the GOSH multisig | external | a new DApp, the GOSH DApp, whose id is the multisig's address |
  | the GOSH multisig | the contract with the deployer and miner code, the three verifier contracts (SNP, TDX, Nitro), the mining root contract, the parameters contract, the mamaboard catalog contract, the order contract of each module operator, which admits that operator | internal | the GOSH DApp |
  | a valid external submitter for account-owned Init | the user's wallet | external | a new DApp of the user, whose id is the wallet's address |
  | a module operator | the canonical account-owned Wallet of its deployment module (D2) | external | a new DApp of the wallet, whose id is the wallet's address |
  | the seller program, with the seller's key, when no book exists for the model and flags | the book | external | a new DApp of the book, whose id is the book's address |
  | a book | the stream contract of each deal | internal | the book's DApp |
  | a wallet, from its `init` under W1 | its Boosts contract | internal | the wallet's DApp |
  | the mining root | the contract of each mining eligibility proposal | internal | the GOSH DApp |

  The account-owned Wallet has an immutable full AVM owner address and deployment nonce. Its 32-byte stable Wallet ID is the BLAKE3 of the domain `tee.market.wallet.identity.v1` followed by NUL, the complete owner address, the nonce and the committed one-byte Boosts constructor mode. This stable ID is its K1 salt, not an Ed25519 key. The registered native external `wallet.init_multisig` Init creates its canonical own-DApp account with no operational key; its external submitter gains no owner or spending authority. The Wallet and Boosts addresses do not change when the owner replaces the operational key. Use the native registered ACDP constructor metadata exactly: `deployment_nonce: Data[32]`, `migrate_boosts: U64` (0/1), `wallet_owner: Address` (full address; not the native mandatory `owner` field). The shared `wallet_account::multisig_deploy_body` builder emits the registered selected-code envelope. Init verifies exact package, own-DApp destination, derived salt and owner metadata; the native host authenticates the committed library selection. The owner-mode role0x84 stores the operational key in the native slot at offset417 (initially zero), then immutable nonce32, full owner64, key generation u64, freshness flags and the original business tail; stable ID is derived, not stored as a signing key. The added 106 bytes incur ordinary native rent.
  Previously stored legacy Wallet state retains its original address preimage for compatibility, but its old key-signed operational constructor is no longer available for new accounts. Method 0 only publishes an inert K2 copy at the separate technical `wallet.publication` address. See [TVM Boost and PopitGame migration](TEE_Boosts_Migration.md).

  The package ids of the table are the 32-byte ids of the packages `book`, `boosts`, `code_store`, `miner_order`,
  `mining_root`, `parameters`, `tee_verifier_nitro`, `tee_verifier_snp`, `tee_verifier_tdx`, `wallet` and
  `mamaboard_catalog`, in this order, one after another: 352 bytes. For a fresh market attached to an existing Root, the non-Root canonical constructor vector appends ASCII `ROOT` and the retained Root account id (32 bytes), giving exactly 388 bytes. The Root itself retains its original constructor/address.
  The `mamaboard_catalog` id is not zero. Each applicable contract takes the exact configured canonical constructor vector; a new Root takes exactly the unanchored 352-byte form;
  reward parameters and an initial locked aggregate are not constructor data (B §5, Vote §2).
  Root starts with zero recognized locked NACKL and absent reward configuration. Only the GOSH multisig's
  later `set_params` installs reward parameters, without changing any K1 address. The contracts are in AVM zerostate;
  the live TVM emission parameters are transferred after network launch. Until they are installed, Root refuses
  `get_tap` and reward requests, creates no reward epochs and issues no rewards. This prevents incorrect
  pre-transfer mining and does not require waiting for all users to migrate.
  The GOSH DApp id is the own `dapp_id` of a contract of the GOSH DApp and the
  `owner_id` of a book and of a wallet. From these values and a key, a model and flags or a module operator's account id
  a contract computes every address it needs; the AVM gives it its own address, `owner_id`, `salt` and deployer at
  `init`, so the init data repeats none of them. Only its book computes the address of a stream contract (B5).
  The seller image and buyer client use the fixed GOSH DApp id and package ids. They derive the other addresses from these inputs and the applicable key,
  model name, flags or module operator account id.
  The GOSH multisig's address is `{dapp_id = owner_id, account_id = owner_id}`, where `owner_id` is its account id; a
  rule that accepts a call only from the GOSH multisig compares the sender's whole address with it. A module operator's
  address has the same form, because W3 accepts no other `owner_contract` of a module, and a rule that accepts a call
  only from the module operator compares the sender's whole address in the same way.
- **K2.** The AVM network upgrade may install the shared contracts in zerostate at their canonical K1 identities, with the same package/code authority and actual native funding obligations as the manual bootstrap below. In that case the existing canonical Root is not deployed again. Its emission configuration is absent until the real TVM reward parameters are transferred through `mining_root.set_params` (B §5); zerostate installation does not invent emission defaults or enable mining. Manual setup remains available at the same precomputable K1 addresses. The following publication/deployment recipe applies when the network has not already installed those accounts. Publishes the market's code once and funds the shared contracts at the start; the GOSH multisig applies it when the market is set up, before scenario 4.1. Publication and start balances. Only an external deploy carries code, and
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
  The Wallet's technical K2 publication uses method 0 with an external inline-code ACDP deploy and the exact
  non-key salt `b"wallet.publication"`. Its validated canonical shared Init names that Wallet package; code is
  nonempty, and the full technical destination is the own-DApp account derived with
  `k1::account_id(package,owner_id,b"wallet.publication",init)`. It enters only `ROLE_PUBLICATION`, has no
  operational authority, emits no business event and deploys no Boosts. A 32-byte operational Wallet-ID or key
  salt is not a publication marker; fresh operational Wallets use `wallet.init_multisig` (W1).
  The unused copies of the stream contract and of the Boosts contract keep nothing and refuse every call (S1).
  GOSH and its multisig pay these deploys. The three verifier contracts do not check who deploys them: their `init` takes the GOSH multisig from the deploy's owner id, so another deployer gets no right. The seller program that deploys a book pays its native deploy and required storage/execution (K1, P7, G6). The three verifier contracts, the contract with the deployer and miner code,
  `miner.order`, mining root, wallet, Boosts and Book use owner-controlled packages, not `no_owner_package`, so the package owner can publish new versions (code selections) in the same package. On mainnet the package owner key is held separately from GOSH multisig custodians; publication authority alone does not authorize a deployed-account upgrade. A new version changes no
  address and no deployed contract: a contract moves to it only by its own `CODE_UPGRADE` (K4). Their first deployed
  code already handles `CODE_UPGRADE`, because code without the handler is immutable (AVM `code-upgrade.md`).
  The remaining fixed packages, including Stream, retain `no_owner_package` and no upgrade handler. The stream checks its canonical deployer (S1), and Book takes numeric `market` only from Parameters (B13).
- **K3.** Admits a new release so that the verifier contracts accept its machines; the contract with the deployer and miner code applies it when the GOSH multisig adds a release (scenario 4.1). `add{snapshot_hash, module_release_id, miner_releases, csp_ids, adapter_digests}` (#1): only from the GOSH
  multisig (an empty `add` also from the contract itself, below), else `unauthorized`. It stores the entry, with `adapter_digests` bound to its module release, and emits `tee.release.added`. It then admits the entry's releases in publication order, the module release first. For each release it emits `tee.release.admitted` and sends `admit{release_id, measurements, csp_ids, module}` (#2) to the verifier contract of the release's platform (the module release to the Nitro verifier contract, with `module = true`; every miner release has `module = false`), and `admit{release_id}` (#2) for each miner release to the GOSH multisig's order contract (R6). One call admits at most 200 releases with at most 655,360 bytes of these messages, because the AVM bounds the events, the messages and their bytes of one execution (AVM config `max_events_per_output`, `max_outbound_messages`, `max_outbound_bytes`). While releases remain, the contract sends itself `add` (#1) with an empty body. That call continues the admissions where they stopped and adds no entry. The GOSH multisig may also send it. The
  source stays in the GOSH L1 repository; the entry binds its hash
   (T §22). Inference endpoints/models are authenticated owner grants and actual measured discovery (T §4), not Parameters membership or the measured image's test catalogue. Hosting provider console plugins are distinct (O §6.4); changing genuinely different executable hosting protocol follows K3 release process.
  GOSH admits only miner releases that the module image of the same entry can deploy at every hosting
  provider its order contract lists, so a paid order has a deployable image and compatible plugin once that module
  serves (R1, R2, U2).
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
  **Wallet, Boosts and Book selection (owner 2026-12-05).** A Wallet accepts the existing reserved native `avm.code_upgrade` external message signed by its own owner key with AVM's native ingress and replay rules under W1. Boosts accepts that native message only from its own K1 wallet through ordinary owner-signed send. Parameters accepts `set_book_code{code_hash,selected_code_id}` only from GOSH multisig and emits `tee.params.book_code` (N4). Each Book observes the latest authenticated native Book-code event on its existing declared Parameters reads; when its selection differs, it sends itself the existing `CODE_UPGRADE` with the approved selection/hash. Accept only the Book's own internal sender and the exact latest approved selection in the native execution snapshot; native VM same-package and state-transition checks apply. No direct administrator upgrade of individual Books, additional approval step, registry or scheduler. A rollback is publication of the previous approved selection using the same event, subject to valid state compatibility. Preserve original offers, balances and actual outstanding business obligations across valid upgrades. Stream has no upgrade handler. Do not retain obsolete ordinary-payment receipt/debt state.
  A security-policy change is a verifier contract upgrade whose new code carries the changed rule, its `scope`, its
  `effective_at` (chain time, chosen by GOSH from the vulnerability's severity and whether a fix is available now, so users can relocate before it)
  and `critical` (whether the change is critical, T §20.2) as constants, and applies the previous rule before
  `effective_at`. `scope` is one ASCII string `<platform>:<product>:<hosting>`: `platform` is
  `snp`, `tdx` or `nitro`; `product` is, for `snp`, the CPU product named by the VCEK or VLEK certificate as the
  verification core reads it (`Milan`, `Genoa` or `Turin`), for `tdx` the FMSPC of the PCK certificate as 12
  lowercase hex digits, or `*`, and always `*` for `nitro`; `hosting` is a hosting provider id as the `miner.order`
   hosting list names it (R1), or "*". `scope` tells readers whom the change concerns. The verifier does not compare it with the evidence: the rows of the policy in force decide which reports it accepts, and a VCEK or PCK report names no hosting provider. For each compatible verifier selection publish the exact selected WASM bytes via existing Code Library / approved source artifact. Keep the policy record exactly once in ordinary admitted static WASM data used by the verifier (not a custom section; AVM rejects custom sections). Locate it in the admitted data segments by the bytes ASCII("tee.policy.v1") || NUL || u32le(json_len) || json; json is compact UTF-8 canonical JSON {"scope":<ASCII>,"effective_at":<u64 decimal string>,"critical":<bool>,"previous":<V4 canonical policy JSON object>,"current":<V4 canonical policy JSON object>}. Sort object keys recursively by byte order, no whitespace/duplicate keys, exact integer/string encoding as V4 policy canonical JSON. The build uses these same record bytes/constants for actual verification; qualification independently rebuilds the admitted executable, opens its unique complete bounded record, compares actual code hash and applied policy, and rejects absent, ambiguous, malformed or unused policy data. The events name the selected code by its hash and do not carry the executable. The measured reader reads the exact executable from the network: the avm.account.init of the deployment that published the code names the same selected code id and its block, and that block holds the code. When no Block Manager gives it, the reader takes the exact public executable of the approved release with the same hash, available before owner binding. The existing T §9.4 tool_data seller/policy path is only an optional resend to an already-bound miner with a registered seller tool. In either case verify BLAKE3 of exact admitted WASM against the actual successful selection and the code hash in the contract's finalized state before opening the tee.policy.v1 static-data record. The input is an untrusted public opening, not policy authority. No contract Code Library read or new network service. Missing opening withholds affected admission; use bounded artifact handling T §15. The current code emits tee.code.selected{selected_code_id,code_hash} in the same execution as authorized CodeUpgradeIntent, valid only if actual VM switch succeeds. Consumers verify exact selected code identity/hash, actual successful native selection and that opening, not a timestamp. A missing opening or current selection refuses the affected operation. For a GOSH Sandbox daughter and its appraisal by the Customer SDK and the parent this is fail-closed: an unopenable current selection refuses affected new sensitive operations and leaves the existing cutoff C unchanged (GOSH Sandbox Security Protocol S3). Preserve advance notice, previous rule before effective_at and no later selection advancing announced deadline; effective critical cutoff follows actual selected policy and P17. Apply each affected verifier, all three for critical Nitro; nitro_epoch latest effective critical Nitro change or zero. V4 raw/cache policy hash changes at effective_at. No new governance transaction or policy service.

### 5.3 Verifier contracts (SNP / TDX / Nitro)

The three verifier contracts implement these rules; they act in scenarios 4.1 and 4.2, and never in a deal.

- **What it is:** A contract that checks a miner's TEE attestation report; there is one per platform.
- **Why it exists:** It proves on chain that a machine runs admitted code before its seller may trade; only registration and renewal pass through it, deals never do.
- **Who deploys it, and when:** The GOSH multisig, once, by an internal message into the GOSH DApp, when the market is set up (K1, K2).
- **Who calls it:** The GOSH multisig: `set_times` (#26) changes its lifetimes, `CODE_UPGRADE` selects a policy and its opening and `lock_code` (#41) locks its code; the contract with the deployer and miner code: `admit` (#2) adds a release and `retire` (#40) sets its `retire_at`; a wallet: `challenge` (#3) asks for a one-time number and `verify` (#5) submits a report; any account, by an internal message: `prepare_collateral` (#4, SNP and TDX) checks platform certificates once; a deployment module's Wallet: `tee.deploy_answer_v2` (#32, Nitro only) answers an order; anyone: `receive` (#19). Each `challenge`, `verify`, `prepare_collateral` and `deploy_answer` pays `CALL_FEE` = 0.01 SHELL once. The standard prepare attachment includes that tariff (G6/V4). A call whose sender and body pass and whose value is below the applicable contract minimum is refused with `not_covered` (1007); a refused call commits no caller operation. Native storage, charges and freezing are governed by the selected AVM profile.
- **What it stores:** The admitted releases, one open challenge per caller, a counter, checked platform certificates and its lifetimes: `admitted`, `challenges`, `counter`, the collateral cache, `times`; and `code_locked` (K4).
- **What it sends:** `verified` (#7) to the wallet named in the owner binding or, for a deployment module, to the module's wallet and, from the Nitro verifier contract, `deploy.order.success` or `deploy.order.failure` (#33) to the seller wallet that placed an order.
- **Which events it emits:** `tee.challenge`, `tee.verify.result`, `tee.verified`, `tee.verifier.times`, `tee.code.selected`, `tee.code.locked`, in the SNP and TDX verifier contracts `tee.collateral` and, in the Nitro verifier contract, `deploy.result` and `deploy.success`.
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
- **V4.** Optionally caches authenticated public collateral for reuse or native input limits; V5 may instead verify the original collateral directly; the verifier contract applies it when `prepare_collateral` arrives, before scenario 4.2. `prepare_collateral{evidence, collateral}` (#4; SNP and TDX; any internal caller that pays, an external one gets `unauthorized`): authenticate the collateral
  under the policy at `block_time` and store it under `cache_key = SHA-256(policy_hash ‖
  collateral_hash)` until `collateral_expires_at`. The standard client attaches the fixed G6 `VERIFIER_PREPARE_VALUE` of 100 SHELL including `CALL_FEE`, with valid surplus retained by the verifier. An authenticated active cache hit stores nothing new and has `CALL_FEE` (0.01 SHELL) as its only contract minimum. A new entry uses the fixed prepare funding and the native state capacity under V7. The verifier pays any storage rent required by the selected AVM profile from its native balance. AVM collects accrued rent on the actual account image before execution. The entry header contributes to its stored footprint. Remaining collateral validity determines cache expiry and does not determine the attachment or a second per-call storage tariff. Either way emit `tee.collateral{caller, cache_key, expires_at}`,
  `caller` the sender's address and `expires_at` the entry's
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
  `binding.owner_contract` for an ordinary miner; for a V2 module, to the actual verified canonical
  module Wallet that submitted `verify`. Fresh module verification without the V2 proof is refused. The existing V2 `module_wallet:{wallet_id,generation}` callback identifies
  the authenticated stable Wallet and current operational generation; `submitter` is the actual native caller, not
  the operator inferred from the owner binding.
- **V7.** Keeps the verifier contract's storage bounded, so it can always serve new callers; the verifier contract applies it on every write (scenario 4.2). Quotas: admitted releases and their indexes, together with the common state header,
  keep room for 33 releases of the largest admissible size. After reserving the greater of this room
  and their actual encoded size, the remaining account-data space is split equally between the cache
  and challenges, including each section's count. A full cache refuses only `prepare_collateral`;
  a full challenge set refuses only `challenge` and cannot prevent `admit` within the 33 reserved releases.
  Expired entries are deleted on every write; `receive` (#19) changes no state.
- **V8.** Registers deployment modules without a list, so any number of module operators run modules and nobody can fill
  a table; the Nitro verifier contract applies it to a `verify` of a module release (scenarios 4.2 and 4.10). Only a
  release admitted with `module = true` gives `evidence = module` (V5); a miner release never does. The contract
  keeps no permanent list of modules: registration lives in the module's Wallet. For fresh account-owned V2, that
  Wallet is the native caller of both `challenge` and `verify`, and the challenge is keyed by that caller. The existing
  `module_wallet:{wallet_id,generation,signature}` proof (exact V12 form below) must authenticate the same canonical native Wallet and its
  current nonzero operational key, equal to the attested module key. The authority event's full immutable owner
  must equal `binding.owner_contract`, the canonical own-DApp operator (W3). Keep the original attestation, nonce,
  binding signature and release checks. The module Wallet receives the authenticated V6 callback and adds its own
  registration to each `tee.deploy_answer_v2` (W4, V12); it stores the actual operator, not itself as the operator.
  The historical single-key registration route is not available for new work. Registration has no time lifetime; new
  operational-key evidence is required for fresh work after rotation. It counts while its `nitro_epoch` is the
  current one (K4), so after a critical `nitro` change every module registers again with a new key (D1). Call #6 is
  retired.
- **V9.** Lists the error codes a verifier contract returns, so a caller can tell why a call failed (scenarios 4.1, 4.2 and 4.10). Codes (§3.2): `unauthorized`, `malformed`, `full`, `not_covered` (1007, including a call below its fee or the fixed funding for preparation), `no_challenge`, `bad_answer` and `1200 + VerifyError`.

- **V10.** Fixes how the other contracts call a verifier contract, so the wallet, the contract with the deployer and miner code and the three verifier contracts agree on every call; each verifier contract applies it to every call (scenarios 4.1 and 4.2). Methods: `tee.admit` (#2), `tee.challenge` (#3),
  `tee.prepare_collateral` (#4), `tee.verify` (#5), `tee.set_times`
  (#26, V11), `tee.deploy_answer_v2` (#32, V12, Nitro only; old `tee.deploy_answer` refused), `lock_code` (#41, K4, input `{}`), `tee.retire` (#40, `retire_at` a JSON integer in the u64 range, chain time in seconds) and, at the wallet, `tee.verified` (#7),
  `deploy.order.success` and `deploy.order.failure` (#33); their ids are those the AVM SDK builder derives from the names. The input
  of each call is one ABI `bytes` value holding one JSON object with exactly the fields of its rule; a
  missing, duplicate or unknown field or a wrong encoding is refused with `malformed`. Encodings: 32- and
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
   code u64; challenge_s and registration_s u64 within V11's u32 range. K4 tee.code.selected has selected_code_id and code_hash as bytes32. In tee.release.admitted, release_id and measurements_sha256 are 32 bytes and platform the ASCII bytes of snp, tdx or nitro. For a VLEK report the core returns the authenticated CSP_ID beside VerifiedTee, and the
  verifier contract decides `vlek` against `admitted[release_id].csp_ids` (V5, T §20.3).
  The new call #32 and wallet calls #33 use this same one-`bytes` JSON form to prevent incompatible encodings. The body
  of fresh call #32 uses the W4-stamped V2 112-byte authority prefix: `operator` (32) ‖ `release_id` (32) ‖
  `nitro_epoch` (u64 little-endian) ‖ stable `wallet_id` (32) ‖ operational `generation` (u64 little-endian).
  One canonical G12 ABI `bytes` value with the V12 fields follows it and ends the body. The obsolete 72-byte
  form remains historical reader compatibility only; `tee.deploy_answer` refuses new calls. In compatible call #33
  operator is W4's authenticated operator (lowercase hex32 account ID, never a caller assertion); hw_identity is hex32.
  The original signed answer retains its original bytes.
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
  64 bytes, `operator` 32 bytes and `address`, the 66-byte address box of the answer (T §22.6):
  the machine's IP and port, encrypted to the ordering wallet's key.
  Its topic is the verifier address (§3.1). Its aggregate payload is 274 bytes:
  64 topic + 14 event name + 26 field names + 8 order + 64 wallet + 32 operator + 66 address,
  within the limit of §3.1. All fields are derived from the same checked success
  answer; the contract does not look into the box. The seller's client reads this event from the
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
- **V12.** Checks a deployment answer against its module Wallet's authenticated registration and sends the result to the
  seller Wallet that placed the order (scenario 4.10). Nitro accepts the current `tee.deploy_answer_v2` selector; the
  historical `tee.deploy_answer` selector is refused before fee/decode. The V2 body is W4's authenticated 112-byte
  registration stamp followed by one ABI bytes JSON object {"answer":"<hex>","answer_sig":"<hex64bytes>"}. Parse the
  exact signed TDA1 (T §22.6), TDA2 delivery/recheck or TDD1 disposal once and derive its order, ordering Wallet and
  module key from the signed answer. Check the actual canonical native module Wallet with its authenticated stable
  ID/current operational generation, the strict V2-domain signature, registered operator, release, current
  `nitro_epoch` and the applicable nonzero hardware identity rule. No duplicate outer order, Wallet or key.

  **Canonical module Wallet V2 forms (V8, W3/W4, V12).** In fresh Nitro module `tee.verify`, the strict JSON
  object additionally includes `module_wallet:{wallet_id,generation,signature}`: lowercase hex32 identifier,
  u64 current generation, lowercase hex64 signature. Both challenge and verification are native calls from the
  canonical module Wallet itself. Verify the current nonzero native authority, the actual attested signing key,
  and the full immutable owner equal to the signed binding's `owner_contract`. The authenticated V6 reply contains
  `module_wallet:{wallet_id,generation}` and the actual canonical module Wallet as `submitter`; W3 stores the
  operator from the verified owner binding, not the submitter. Fresh module work needs current registration;
  historical single-key events are reader compatibility only.

  The module V2 signature preimage defined by `module_identity::preimage` is the domain bytes followed by
  `gosh[32]`, canonical full native Wallet address[64], stable `wallet_id[32]`, `generation:u64le`, and digest[32].
  Sign SHA-256 of that preimage with the actual attested operational key. Domains are the exact ASCII strings
  `tee.module.registration.v2`, `tee.module.answer.v2`, `tee.module.relay.v2`, each followed by one zero byte.
  The registration digest is SHA-256 of the original 32-byte challenge nonce followed by the 32-byte owner-binding
  digest. Fresh answer digest is SHA-256 of the exact raw TDA/TDD answer. Its G12 JSON is exactly
  `{answer,answer_sig}`, lowercase hex of the signed original bytes and hex64 signature. The Wallet writes the
  canonical 112-byte authority prefix above; the native verifier checks the actual full source/current authority.
  `deploy.answer_v2` numbered evidence retains those original signed bytes and dispatched stable ID/generation.

  **Accepted daughter receipt and historical relay.** Only a verified V2 delivery or terminal disposal with an
  actual outgoing notification records a pending receipt, not ordinary answers, rechecks or nonterminal cleanup.
  Each record retains the original receipt identifier (original V2 signed digest), stable Wallet ID, original key
  generation and real signing key, operator, order, daughter module generation and kind. It is an unresolved
  obligation, not a new order history; do not expire or discard it arbitrarily. Its native stored record is 153 bytes,
  with one four-byte section count while any are present. Prior accepted work remains tied to its exact authority.
  A current-key relay of the same accepted receipt uses exactly `{answer,answer_sig,relay,receipt_id,relay_sig}`,
  where `receipt_id` is hex32, `relay_sig` hex64, and `relay` is `certify`, `record` or `dispose`. Verify the original
  answer against its retained original key/generation, and the separate current RELAY-domain signature. The relay
  digest is SHA-256 of `receipt_id[32] ‖ mode:u8 ‖ SHA-256(answer)[32] ‖ original_answer_sig[64]`, with modes
  certify=0, record=1, dispose=2; the current canonical operator, release and policy epoch must remain authorized.
  No fresh work is admitted by historical relay. For the actual terminal acknowledgement use
  `tee.module.receipt_terminal`, fixed 49-byte body `receipt_id[32] ‖ order:u64le ‖ module_generation:u64le ‖ kind:u8`,
  kind 0 delivery or 1 disposal. Only the authenticated canonical terminal MinerOrder matching the retained receipt
  resolves it; an intermediate CodeStore callback is not terminal. An exact authorized terminal-only repair may
  acknowledge an already resolved R7 receipt but cannot create a new live delivery or alter business state. Its
  existing separate native `MODULE_TERMINAL_ROUTE` funds the 2-SHELL receiver reserve plus potential delivery fee;
  original custody and exact R7 settlement are unchanged. Program integration notes are not a second source of
  normative wire forms.

  For ordinary TDA1, emit the deploy.result summary of V10 derived from the
  checked answer and `operator`, and, on success, the bounded `deploy.success` event of V10, and send to `wallet`
  (#33) `deploy.order.success{operator, order, module_pubkey, answer, answer_sig, hw_identity, nitro_epoch}` for a
  success answer, with the `hw_identity` of its `DeployCert` (T §22) and the current `nitro_epoch`, or
  `deploy.order.failure{operator, order, module_pubkey, answer, answer_sig}` for a failure answer. The V12 input of a fresh answer is exactly {answer,answer_sig}. Historical relay uses GOSH_Sandbox_Canon_Changes.md C10.2. A recheck answer (D2, T §22)
  has `order = 0` and is checked and sent like any success answer; a failure answer with `order = 0` is `malformed`, because orders count from 1 (R2) and a failed recheck sends nothing (T §22). The verifier keeps only unresolved accepted V2 delivery/disposal receipts until their exact terminal acknowledgement, not ordinary answer history;
  the deployment module sends each attempt's answer by D2 and D3 and resolves each attempt at most once; progress to success remains conditional on D3/D4.
  A result acknowledges a pending answer only when its order, wallet, operator, attempt and
   answer_sha256 match the exact answer; D3 reconciles original submission and downstream W6 before any retry, never repeats an unknown or completed outcome. A recheck answer is sent once (D2).

### 5.4 Spot order book

The spot order book of each (model, flags) implements these rules; they act in scenarios 4.3 to 4.8.

- **What it is:** The market of one model and its flags: it lists the sellers' offers, creates a stream contract for each order and passes each top-up to its deal.
- **Why it exists:** Buyers need one place per (model, flags) to find sellers, to order a deal and to top it up, and the market needs one place that keeps the commission and publishes the result of every request.
- **Who deploys it, and when:** Any seller program with its seller's key, at the exact K1 Book address when absent for a valid model and flags 0 to 7 (K1, P7). No listing.
- **Who calls it:** Seller wallets `sell`/`withdraw`; buyer wallets `order`/`next`; its streams `closed`/`ended`; AVM exact deploy/transfer callbacks; itself `CODE_UPGRADE` under K4; anyone `reclaim`/`receive` under their rules. No Parameters membership call.
- **What it stores:** Offers by (seller wallet, provider id), `failed`, `order_counter`, `fund_next` (B10).
- **What it sends:** Stream deploy, `fund`, `receive` top-ups, original refunds and its own `CODE_UPGRADE` under K4.
- **Which events it emits:** `tee.book.created`, `tee.offer.stored`, `tee.offer.list`, `tee.offer.deleted`, `tee.stream.deployed`, `tee.stream.rates`, `tee.stream.failed`, `tee.stream.reclaimed`, `tee.request.closed`, `tee.stream.ended`.
- **In which scenarios it acts:** 4.3 to 4.8.

Rules:

One per (model, flags), deployed by the seller program by an external message at its K1 address, in its own DApp (K1, P7). A deploy to an existing book is refused before `init`; the sender
pays the fees and the rest of the value returns. State: offers by (seller wallet, provider id); `failed`, the
deploys that failed and are not paid back yet, with original aggregate returned amount and the B5 retained original backing/payer opening (B14); minimal in-flight deploy records under B5; `order_counter` (u64); `fund_next` (B10);
No listing state, cached global market values or periodic membership check. The existing Parameters market readers also declare the Book-code event read; no extra polling or control service (K4/N4).

- **B1.** Accepts an offer only from a registered seller wallet and only as its miner signed it; the book applies it when `sell` arrives (scenario 4.3). `sell{wallet_pubkey, registration, offer, signed_at, offer_sig}` (#9):
  the sender is `wallet_address(wallet_pubkey)` (G9), else `unauthorized`; the Book has a valid B13 numeric market snapshot; the full signed provider endpoint is canonical under T §4; `registration.expires_at > now`, else
  `not_active`; `rates` as G3 and G12 fix them and `text` with the SHA-256 of `rates`, else `malformed`; the pricing method of `rates` is the `flags` of this Book, else `bad_offer`; `offer_sig` verifies under `registration.miner_pubkey` over
  the G10 preimage with this book's address, `wallet_pubkey`, the offer body and `signed_at`, else `bad_offer`;
   signed_at strictly increases for this pair; exact signed expires_at > now, <= signed_at+current offer_lifetime_s and <= registration.expires_at. New compatible signed sell includes add_slots:u32, slot_backing:u128, expires_at:u64, boost_previous_signed_at:u64 and boost_through:u64 in G10/G12. add_slots=0 is renewal only of existing remaining slots; a new offer needs positive add_slots. slot_backing positive and sufficient for one actual required G8 allocation. An existing outstanding allotment cannot change unit: withdraw and reconcile it first (P8). Attach exactly the additional backing add_slots*slot_backing plus incremental actual native storage/effects; surplus is not capacity and returns under G6. Reject overflow or insufficient funds. Verify signed original fields, not owner-provided capacity alone; measured seller must enforce P8 across all Books. Prevent replay after exhaustion/withdrawal: retain last accepted signed_at and the maximum still-live signed expiry of all accepted versions (one replay horizon) for this offer identity while any older signature could execute. The signer may not issue overlapping successors with a shorter expiry; the Book rejects any successor that would shorten that horizon. If a nearer eligibility cutoff requires withdrawal, do not renew at a shorter overlapping expiry: withdraw, reconcile, retain the previous replay horizon and do not release an unresolved signed increment until its native outcome/orderability is reconciled. A repeated/stale signed increment cannot create a new allotment after deletion. An expired offer does not carry its old slots into a new sell: reconcile/remove old backing, require a new positive increment from P8. Prune the tombstone only after that maximum replay horizon and reconciliation of the old outcomes. Do not retain lifetime history.
- **B2.** Store or replace the authenticated offer for (sender, provider id), with exact signed expiry, stored_at=now and original frozen slot_backing. Each sell reserves native storage rent for twice the configured offer lifetime (`OFFER_LEN × offer_lifetime_s × 2` SHELL base units); the actual signed expiry and allotment backing are unchanged. Keep remaining authorized allotments from previous version and add exactly add_slots newly authorized funded allotments; a renewal cannot restore consumed slots. Remaining funds attributable to allotments are count × slot_backing; derive count from this exact relation or store count, not a second accounting ledger. On order decrement one full allotment regardless of current native fee. For eligible old offer renewal compute only B §2's completed proved interval and forward it through the existing wallet offer notification; no speculative credits. Store and return the actual exact endpoint in the offer, indexed by its derived provider digest with full-byte equality. Emit the bounded tee.offer.stored with provider:Data32 instead of the former slug; read the exact endpoint from the companion `tee.offer.endpoint` of the same transaction and check its digest. It carries the SHA-256 of `rates`, which the Book also stores in the place of `rates`; directly after it `tee.offer.list` carries `rates` and the text in numbered parts, which a reader joins. Rates and endpoint remain frozen per offer. No Parameters pair check. A signed offer authorizes bounded reserved capacity, not a promise of future provider uptime. On known loss of qualification stop new work and withdraw (P8); Book rejects expired/unfunded/consumed offers.
- **B3.** Lets a seller take one of its offers down at once and is the one way an offer leaves the book; the book applies it when `withdraw` arrives, when it deletes an expired offer (B7) and when its final funded slot is consumed (B5) (scenarios 4.3 and 4.4). `withdraw{provider}` (#10), with `provider` encoded as `u32le(32) ‖ endpoint_digest[32]` (G12), deletes the offer for
  (sender, provider id) if present. A malformed provider field is refused with `malformed`. Deleting an offer removes it,
   emits tee.offer.deleted{seller_wallet, provider, signed_at} with the raw Data32 endpoint digest and returns the available backing net of actual native return cost under G6.
- **B4.** Accepts an order only for an unexpired offer and with enough money; the book applies it when `order` arrives (scenarios 4.4 and 4.6). `order{seller_wallet, provider, buyer_pubkey, buyer_box_pubkey, rates}` (#11), with `provider` encoded as `u32le(32) ‖ endpoint_digest[32]` (G12), the rates the
  buyer expects, and a fresh one-time X25519 public key `buyer_box_pubkey` of 32 bytes, else `malformed`; the Book has a valid B13 numeric market snapshot; the offer for (seller wallet, provider id) exists and is unexpired, else `no_offer`; the SHA-256 of the order's
  `rates` is that of the offer, else `terms_changed`; the
   buyer funds at least the G3 deposit with its commission and G6/G8 native obligations. Require at least one remaining seller-authorized slot with its frozen slot_backing sufficient for the actual current G8 required backing, else not_covered. Never increase slot count from a reduction in current fees. Refund refused order under G6.
- **B5.** Consume one whole frozen slot_backing allotment from the selected offer's remaining authorized slots; no repricing can create another slot. Refuse if the allotment no longer covers actual G8 required seller backing; delete exhausted offer. Increment order_counter and deploy Stream with S1 original deal_money=m and handover_backing=one frozen allotment. Buyer funds native Book-side deploy/init/callback costs from m (actual committed debit and required reserve); seller backing remains the original seller allocation, available to protect buyer under S5/S9. Do not subtract these costs from both. Send buyer remainder plus backing. Keep minimal in-flight record keyed by exact Stream address/callback identity with backing and payer split, original counter and recoverable original terms reference; on failed Init retain missing original backing alongside failed aggregate until B14, on success send actual unused buyer-funded deploy reserve immediately to the exact original Stream through an ordinary native receive, then discard the in-flight deploy record. Do not retain a separate forwarding receipt, refusal state or retry ledger. S5 distributes any actual balance received according to its original buyer/seller waterfall even if the Stream is done. Retain the exact endpoint opening in the original in-flight record until successful Init or failed-deploy liability resolution. The compact deploy event plus the state of the stream account or the retained original S1 is sufficient to reconstruct S1; extended covered record follows X11.4. No full ordinary deal registry. Emit existing bounded tee.stream.deployed. A matching native callback records actual outcome/return; successful callback is not a free Book credit. On failure emit tee.stream.failed and retain aggregate for B14. To keep the event bounded, the one field terms of tee.stream.deployed is the raw concatenation
  `stream_account_id` (32), `seller_wallet` (64), `buyer_wallet` (64), `buyer_pubkey` (32), `buyer_box_pubkey` (32),
  `miner_pubkey` (32), `tls_spki_sha256` (32), `commission_bp`, `order_counter` (each u64be), `deal_money` (u128be), `u8(32) ‖ SHA-256(exact provider endpoint ASCII)` (G10).
  The stream address is `dapp_id ‖ stream_account_id`, with `dapp_id` from the emitting book's address (the
   event topic, §3.1 and K1). Readers open the exact endpoint and backing from the deployment event or the retained record of the Book, verify the digest before P10/P16/C2, and the buyer client also reconstructs the exact K1 address before C2. The seller program takes the address from the event of the canonical Book, which has computed it. The event has 64 + 19 + 5 + 320 + 1 + 32 = 441 aggregate bytes. Do not include the full URL or certificate in the event. Directly after it, or after the `tee.stream.extended` of an extended deal, the Book emits `tee.stream.rates{rates, stream, part, parts}` with the deal's `rates` in numbered parts and its address, so that everybody reads there every price of each deal.


- **B6.** Reports one list to buyers (scenarios 4.4 to 4.8). Accept #15 only from a stream of this book (G9), else `unauthorized`. Check G12, S2 row bounds and the totals against G3 and the frozen rate, else `malformed`. Allocate the reported seller sum and attached commission in row order as S3.
  Read B13 once. Use the prior closed-hour snapshot for all rows, count each positive row for Boosts §3 and emit one `tee.request.closed` with the sender as `stream` and actual totals (§3.1). Apply B9, B10 and X7 once per report.
  Readers join the numbered `tee.request.rows` parts of the authenticated `tee.request.closed` event. Check stream, sender, seller, report hash, row count and frozen S1 terms. Verify the signature over the signed stream, model and list (G4) or the buyer certificate (S4). For #14 derive the lone row from that certificate. For every answer match stream and request number, code, status, token counts and times against any retained receipt. Replay G3 and S3 with `tee.stream.rates`, actual outputs and attached commission. Check event totals and compare the attached commercial commission with the row ceilings. Missing history leaves a result unverified. Finalized S3 or S4 settles that exposure even if Book publication fails.
- **B7.** Keeps the book's storage bounded with a few deletions per write, so offers that expire together never stop the book; the book applies it on every write (scenarios 4.3 and 4.4). Besides the offer that a `withdraw` or an `order` deletes (B3, B5), each write deletes the expired offer with the earliest `expires_at`, if any, excluding offers whose seller wallet is the sender (B3), so expired offers leave at the pace of the writes; while there is still no room for the offer of a `sell` or for the failure of an `order`'s deploy (B5), it deletes the next expired offers in that order, and if none is left and there is still no room, it refuses with `full`. The owner's ceiling of 2,000 live offers per book is a policy ceiling, refused with `full`, not a capacity: actual capacity is the book's state byte bound, counted with the room reserved for the failure of every in-flight deploy (B5), and its outstanding obligations; there is no other live-offer cap. An expired offer is never matched (B4). Remove its original backing under B1/B3 and send the available amount to its original seller wallet by ordinary native receive, with the applicable approved fixed outgoing funding under G6, without classifying the route or calculating its actual fee. Do not retain a payment receipt, refusal/retry record or a confirmation gate on a new valid signed sell. Never carry expired backing into a new sell as fresh capacity. Preserve the maximum still-live replay horizon under B1.
- **B8.** Lists the error codes the book returns, so a caller can tell why a call failed (scenarios 4.3, 4.4 and 4.8). Codes (§3.2): `unauthorized`, `malformed`, `not_active`, `full`,
  `not_ready`, `not_covered`, `no_offer`, `terms_changed`, `bad_offer`, `closed`.
- **B9.** The referral rule is GOSH_Sandbox_Extensions.md X7. Only the free surplus after protected balances, actual native obligations and B10 may fund a referral; no fixed additional fee reserve.
- **B10.** After a canonical `closed` with a valid B13 snapshot, use its fixed N2 values `BOOK_KEEP` and `TOP_UP`. Compute free native balance after the other effects of this execution, protected offer backing, actual failed-deploy returns and actual in-flight deploy exposure, counting each once. If `TOP_UP` is positive and free balance exceeds `BOOK_KEEP` plus `TOP_UP` and its approved fixed outgoing funding under G6, send `TOP_UP` by ordinary `receive` to the shared contract at `fund_next`. The order is SNP, TDX and Nitro verifiers, code-store, mining root, Parameters, then back to the first. Advance `fund_next` only with the committed source send. Apply B9 after B10, counting the top-up and its fixed outgoing funding once. No other party's principal funds the transfer. Native execution supplies the actual outcomes and returns under G6/G11.
- **B11.** Passes a top-up to the open deal, so a session stays with its seller; the book applies it when `next` arrives (scenario 4.8). `next{stream}` (#20): `stream` is another address in the book's DApp, else
  `unauthorized`. Effect: send all of it with `fund{payer}` (#21) to `stream`, `payer` being the sender; the stream contract checks it (S7). The book needs
  no offer for this: the deal keeps the selected offer's rates and provider id (S1). A refused `next` returns its
  money, less the fee of that return.
- **B12.** Publishes the end of a deal, so buyer and seller see it; the book applies it when `ended` arrives (scenarios 4.6 and 4.7). `ended{handover, seller_wallet}` (#22) only from a stream contract of this book (G9), else `unauthorized`: emit `tee.stream.ended` with the sender as
  `stream`, `seller_wallet` and `handover`; the attached SHELL stays in the book's balance.
- **B13.** A canonical successful Book Init retains the canonical model_name, SHA256(model_name) as model_hash and the flags 0 to 7 of its salt and emits tee.book.created{model_hash,model_name,flags}. No whitelist/listed bit, direct listing decision, membership funding or callback. Read the exact Parameters internal event tee.params.market, class 0x0fdd0f8eb92c016d, full K1 source (N4). The latest event visible in the message's native block-start snapshot and committed thread references governs. Declare the read on sell, order, receive and forwarded closed as before; a `sell` or `order` without a valid numeric snapshot is refused with `not_ready`; `receive` and forwarded `closed` preserve the actual received value and existing obligations. Without a valid numeric snapshot B10 sends no top-up. Freeze new deal economics and offer expiry at acceptance. Existing obligations keep their S1 terms. All canonical Books have equal access to the numeric event.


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
- **Who calls it:** The book: `fund` (#21) adds money; the seller wallet: `handover` (#35) publishes the encrypted endpoint, and again with a new one; the seller wallet: `invoice` (#13) asks for payment, says that the seller works or ends the deal; the buyer wallet: `refusal` (#14) reports a refusal; the buyer wallet, or anyone after the seller's silence of S5: `close` (#17) asks for the end of the deal or ends it; anyone: `receive` (#19).
- **What it stores:** The deal's terms, the request numbers already paid or refused and whether it is closing or ended: `model_hash`, `model_name`, `buyer_wallet`, `buyer_pubkey`, `buyer_box_pubkey`, the seller's wallet, keys, `rates` and `provider`, `commission_bp`, `deal_money`, `used`, `last_activity`, `requested_at`, `done`, `handover_sent`; and the totals of the current small mining epoch (S10).
- **What it sends:** One payment per list with positive pay and `paid` (#16) with the paid work of an epoch (S10) to the seller wallet, `closed` (#15) once per invoice or buyer refusal and `ended` (#22) to its book, the money of a `fund` that it does not take to its payer (S7) and, when it ends, the refund to the buyer wallet and, after a deal without a handover, the rest of the handover fee to the seller wallet (S5).
- **Which events it emits:** `tee.stream.funded`, `tee.stream.topped_up`, `tee.stream.refunded`, `tee.stream.closing`, `tee.stream.empty_invoice`, `tee.stream.handover`. The book publishes each report (B6).
- **In which scenarios it acts:** 4.4 to 4.8.

Rules:

Each number settles once.
- **S1.** Ensures that only the book creates a stream contract and fixes the deal's terms; the stream contract applies it when it is deployed (scenario 4.4). `init` accepts only a deploy from the contract that created its DApp,
  the book (G9); an external deploy makes an unused copy (K2), which keeps nothing and refuses every call. Terms: `model_hash, model_name,
  buyer_wallet, buyer_pubkey, buyer_box_pubkey`, the seller `{seller_wallet, miner_pubkey, tls_spki_sha256, rates,
  provider}`, the deal's `commission_bp`, the book's value when it created
  the deal (B5, B13), and `deal_money`, the money the buyer sent with `order`. Later changes to the book's values
   leave terms in force. New Init adds the exact model name after the hash as a fixed 128-byte zero-padded field and appends handover_backing:u128 after deal_money:u128. The hash must equal SHA-256 of the unpadded model name; 452 + rates + 1 + len bytes; the `flags` of the Book are the pricing method of `rates` (G3); keys, hashes and two addresses as bytes, `rates` as in G12, u8(len) ‖ exact canonical provider endpoint (1..255 ASCII bytes), commission_bp u32, deal_money and handover_backing u128, all integers outside `rates` little-endian. B14 and G12 use precisely this encoding; readers recover endpoint and backing from the state of the stream account or the original opening that the Book retains for that stream address, verify the compact event's endpoint digest rather than extending the event.
  State: `used` (the highest request number already paid or refused and which of the 1,023 numbers below
  it were; every lower number counts as used), `last_activity` (the time of the seller's last message, S5), `requested_at` (the time of the
  first `close`, none before), `done`, `handover_sent = false` and the totals of S10. `init` sets `last_activity = now` and emits
   tee.stream.funded with actual buyer-funded portion received: deal_money less actual Book-side buyer-funded deploy charges/reserve/callback obligation not returned yet; separately retain original handover_backing (B5/G8). Returned buyer-funded deployment reserve arrives at the exact original Stream via W2 under B5. It is not a new purchase or direct Book-to-buyer refund; S5 distributes it, including after done. For no handover cumulative completed buyer principal never exceeds original deal_money; reserve returns from successful payouts are unencumbered only after that payout's original outcome.
- **S2.** Verifies an invoice (scenarios 4.4 to 4.8). Require #13 from `seller_wallet` (G9), else `unauthorized`; `handover_sent`, not `done`, else `closed`; `registration.miner_pubkey` equal to S1 `miner_pubkey` with `expires_at > now`, else `not_active`.
  Verify G4 once. Require status 1 or 6 with used lines whose numbers increase strictly, stand in `rates`, have a count above 0 and are the lines that G3 selects for the length of the request, or status 3–5 without a used line, else `bad_cert`. Invalid count, inexact length or trailing bytes give `malformed`.
  Stage each positive `n` in order in the S1 window. Reject the entire list with `closed` for zero, duplicate, used or stale numbers or displacement of a number in the same list.
  An invoice with an empty list is an **empty bill**, the seller's short message that he works: the checks of the sender, the
  deal and the registration apply to it; it pays nothing and is reported to no book. The byte `1` at the end of an invoice makes it, with a
  result or empty, the **last bill**: once it is applied, the deal ends in the same execution (S5).
- **S3.** Pays one invoice in one transaction (scenarios 4.4 to 4.8).
  1. Roll S10 once. Protect final close and distinct G6/G8 obligations. Set aside one `ROUTE` for #15. If it cannot be funded, return `not_covered`. Rejection commits no row or business effect.
  2. Apply G3 separately to each answer up to the G3 maximum. Use the original counts and lines for each. Refusals owe zero. Choose the largest total payment up to the sum of dues affordable with the required outgoing funding. Assign it in list order up to each due. Assign the remaining funds in that order up to `ceil(pay × commission_bp / 10000)` per row. Use checked arithmetic.
  3. Commit every number even at partial or zero pay. Set `last_activity = now` and count each row in S10. Send the positive sum once by ordinary receive to the seller wallet and #15 once to the book with actual total commission. No settlement callback or arrears.
  The rest stays in the deal. The caller pays its own gas.

  An accepted empty bill (S2) only sets `last_activity = now` and emits `tee.stream.empty_invoice{last_activity}`, also as the last bill;
  the stream is the event's only topic. A refused one emits nothing. An invoice with a result emits no such event: the report of the
  book (B6) shows it.
- **S4.** Records a buyer refusal at zero (scenario 4.5). Require #14 from `buyer_wallet`, else `unauthorized`; `handover_sent`, positive unused `n`, not `done`, else `closed`. Check the TMU5 signature,
  status 3, 4 or 5 and no used line, G1 `context` for this deal and number,
  this `model_hash` and S1 `miner_pubkey`, else `bad_cert`.
  Roll S10 once. Consume `n` and send #15 with its one G12 row, zero pay and zero commission. Insufficient report funding after protecting close gives `not_covered` without effect. S2 and S4 share the same window.
- **S5.** Ends the deal with the seller's last bill, or after his silence, and settles the original buyer and seller entitlements under S5/S9. The contract only takes bills and counts no time after a `close`, so an answer is paid however long it runs. The stream contract applies it when a last bill or a `close` arrives (scenarios 4.6 and 4.7). `close` (#17), in this order:
   1. Done refuses new deal funding and invoices; a repeated close returns `closed` (1006), without another allocation, work delivery or ended notice. No nominal unpaid principal, refusal debt or payout retry state survives final close; without handover the Stream retains the remaining original buyer and seller allocation bounds solely for the actual late B5 reserve below.
   2. When `now > last_activity + 1,200`, a `close` from anyone ends the deal as under 5. The close caller supplies only the missing native funding; if existing usable balance is sufficient no extra attachment is required. If insufficient, return `not_covered` with no close or lost work; without paid work send no work report.
  3. Otherwise the first `close` from the buyer wallet sets `requested_at = now` and
     emits `tee.stream.closing{requested_at}`; from then on the deal takes no new money (S7), and invoices, empty bills and
     refusals are accepted until the deal ends (S2, S4). If the epoch changed and contains paid work, fund the required S10 delivery first; on insufficient coverage refuse without changing state.
  4. Any other `close` returns `not_expired`.
   5. The end. The seller's last bill (S2) ends the deal in the same execution, after its result is paid, also without a `close` before it. The contract sets done once only after the mandatory Book end notice, both Wallet deal-ended notices and the outgoing funding of any outstanding **already paid** S10 work are covered. Allocate only the actual available native funds in this execution, deducting the approved fixed outgoing funding of each final output once (G6). After handover, send the available buyer funds to buyer_wallet. Without handover, return up to original deal_money to buyer_wallet first, then return the available remaining seller backing. Send each payable positive allocation once by ordinary native transfer, and send ended{handover=handover_sent,seller_wallet} once without a settlement receipt. Exhausting the actual balance or having too little for an allocation's own fixed outgoing funding creates no claim on future top-ups.
   `last_activity` is the time of the seller's last accepted message: a `handover`, or an `invoice` with a result or empty; before the first of them it is the time of Init. A message of the buyer or of the book never moves it.

   **Actual late B5 reserve only.** If a new Stream is already done when an ordinary non-callback `receive` from its exact VM-authenticated originating Book brings actual unused buyer-funded B5 deploy reserve, return only that actual incoming SHELL, capped by the post-native available balance and net of the fixed applicable G6 outgoing funding: after a handover all of it to the original buyer; without a handover allocate to the original buyer up to its remaining original deal_money, then to the original seller wallet up to its remaining original handover_backing. Decrease each bound in the source execution by the part it allocates. Send each payable positive part once. A bound creates no claim on unrelated funds and records no recipient outcome. Do not allocate unrelated old balance, reopen the deal, create a nominal unpaid claim or require a repeated close. An arbitrary sender's top-up, an automatic native failure refund or a callback is not this B5 ownership proof. Deduct only the fixed applicable G6 outgoing funding and unresolved distinct exposure under G6/G8; a caller-chosen reserve cannot reduce the refund. For buyer accounting the buyer's available funds are the actual balance of its own wallet; S5 final refund, S7 returns and B14 reclaim arrive there by W2 and need no association with an original transfer. The Stream's outgoing intent or ended event is not receipt of funds. No additional refund event, destination field or contract ledger is required; ordinary S7 event encoding stays unchanged. Protect buyer principal without handover within the funded window; late rent/unknown future network charges are not unconditionally guaranteed.
- **S6.** Codes (§3.2): unauthorized, not_active, closed, bad_cert, not_expired, malformed, bad_handover and not_covered. A first handover whose positive backing transfer cannot fund the approved fixed outgoing funding of its `receive` (G6) returns not_covered without committing the handover.
- **S7.** Adds money to the deal; the stream contract applies it when `fund` arrives (scenario 4.8). `fund{payer}` (#21) only from the book, else `unauthorized`; with `payer` = `buyer_wallet`, `handover_sent`, not closing and not `done`:
  emit `tee.stream.funded` with the money that came in. Otherwise return the whole principal to payer using the separate native return funding,
  preserve stored state (including original terminal Wallet notification obligations) and emit `tee.stream.refunded{amount}`; a refusal could not send it (§3.2).

- **S9.** Publishes the endpoint only for the buyer, as a fact signed in the seller's TEE, returns the handover fee to the seller, and lets an open deal follow a new endpoint; the stream contract applies it when `handover` arrives (scenario 4.4).
  `handover{enc, ciphertext, miner_sig}` (#35; method `tee.stream.handover`): only from the deal's seller wallet,
  else `unauthorized`; the deal is not `done`, else `closed`; `enc`
  is 32 bytes, `miner_sig` 64 bytes and `ciphertext` from 16 to 299 bytes, else `malformed`; `miner_sig` verifies
  under the deal's `miner_pubkey` over `SHA-256("tee-market/v1/handover" ‖ 0x00 ‖ this address ‖ enc ‖ ciphertext)`
  (T §10.11), else `bad_handover`. Emit
  `tee.stream.handover{enc, ciphertext, miner_sig}`; set `last_activity = now`; the first time, also set `handover_sent = true` and send
   the unused original seller handover_backing less the approved fixed outgoing funding of its `receive` (G6). Count the amount as sent in this execution; the output requests no application receipt. A positive payout must be funded before committing the first handover. A later handover sends no payment.
  Store none of those fields. The seller wallet pays the gas. The event uses
  `64 + 19 + 22 + 32 + 64 = 201` bytes and the ciphertext, 16 bytes longer than the address (T §10.11), so at most 500 bytes, the AVM limit of §3.1. The flag starts false at `init`; the byte fields use raw bytes in the event and lowercase hex in the call.

- **S10.** Reports the deal's paid work to the seller's Boosts contract once per small mining epoch of 300 s, so that
  NACKL mining can reward what was sold in it; the stream contract applies it to every accepted call (scenarios 4.4 to 4.8).
  It keeps the totals of one epoch: `epoch = floor(now / 300)`, the `input`, `cached` and `output` tokens, `amount` (the sum of
  row pay) and `commission`, `paid_n` of statuses 1 and 6 and `refused_n` of statuses 3–5 (S3, S4). Use the actual allocations in the epoch of acceptance for every row, even across a boundary. A contract
  does nothing by itself, so a `handover`, `invoice`, `refusal`, `fund` or `close` that it accepts in a later epoch first sends
  `paid{model_hash, model_name, totals, provider_id}` (#16) to the seller wallet and starts empty totals; the last bill or `close` that ends the deal (S5) sends
  them too. Totals without a paid amount are not sent, nor is a delivery that the balance does not cover. A terminal close with outstanding paid work preserves it and refuses unless its report route and mandatory Book and both Wallet end routes are funded; the explicit closer supplies only the shortfall under S5. `paid`
  carries no money: the seller wallet pays what its Boosts contract needs for this work (W7).

The buyer never reuses a number. Only acceptance consumes it on chain.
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
- **What it sends:** The wallet forwards the key holder's signed calls and requests native callbacks according to G11. It sends `challenge` and `verify` to a verifier contract, `sell`, `withdraw`, `order` and `next` to a book, `handover`, `invoice`, `refusal` and `close` to a stream contract, and `order` to an order contract. A deployment module's wallet sends `deploy_answer` to the Nitro verifier contract. The wallet deploys its canonical Boosts at Init, with the funding specified in W1. It also sends that contract its counts and `boosts.paid` (#43); the accrued storage rent of the Boosts account goes with the first of these messages (W7).
- **Which events it emits:** `tee.registration`, `tee.machine`, `tee.wallet.boosts_dropped`, `tee.wallet.sent` (W1), `tee.deal.ended`, `tee.call.failed` (G11) and, from a deployment module's wallet, `tee.module.active`.
  For each `receive`: `tee.received` (W2).
- **In which scenarios it acts:** All of 4.2 to 4.8, and 4.10.

Rules:

One standard code for buyers and sellers, at the exact canonical `wallet_address(wallet_id)` (K1, G9). All fresh operational Wallets use `wallet.init_multisig`, the immutable full owner address and deployment nonce; the migration flag selects the distinct stable identity and Boosts constructor. Native method 0 is only the inert K2 package publication at its distinct `wallet.publication` marker address, creates no Boosts and carries no business authority. The historical role4 decoder remains for already-stored accounts, not fresh operational creation. Compatible legacy field names `key` and `wallet_key` are the stable Wallet ID in the new mode, never the operational signing key. The fresh creation event is `tee.wallet.created_v2{wallet_id}`; historical `tee.wallet.created{pubkey}` remains readable only.

- **W1.** Lets only the key holder make the wallet send a message, and only once; every wallet applies it to each signed message (all scenarios). `send{to, method, body, value, fuel}` (#18): an external message whose signing key equals
  the current operational key in account-owned mode (the original Wallet key in the legacy form), else `unauthorized`; a send whose method is boosts.paid (#43) or boosts.counts (B §2) is refused with unauthorized: these trusted work and earned-interval messages may be emitted only by wallet code after the authenticated Stream or Book path (W7/B §2), never by owner-signed generic forwarding; send one owner-requested business internal message (with any accrued Boosts rent carried by the first actual Boosts message under W7/B §5) and emit
  `tee.wallet.sent{body_sha256, method, nonce, to, value}` with that message's native ingress nonce, a u64, for business/event correlation. AVM owns native external authentication and signer-scoped replay protection. The owner has explicitly chosen to retain the current Wallet command validation and its monotonic executed-nonce check for the existing callback/business correlation. The Wallet owner and its application are responsible for command ordering and globally unique command identity across key changes; parallel submissions must respect the retained validation and a lower-numbered command that executes later is not accepted. The Wallet does not add another callback identity or outstanding-callback list. Use the existing SDK native signing/nonce/expiry rules and observe the relevant finalized business fact under G6/P19; `tee.call.failed{nonce,status,to}` keeps the original signed command identity for the callback. W6's one unresolved ordinary deployment purchase remains a distinct business association. A Wallet self-upgrade is the native reserved `avm.code_upgrade` under K4, authorized by its owner and native same-package/atomic selection rules. Publication or an arbitrary internal message cannot upgrade a Wallet.
  In account-owned mode, only the exact immutable internal owner may call `wallet.set_operational_key` with the new 32-byte key. Zero disables new external calls. Every new native external Wallet call authenticates the current operational key; a replaced key cannot authorize new external calls. The setter does not change the owner, stable ID, nonce, existing deals, offers, rentals, registrations or accepted obligations. Ordinary authenticated internal deliveries, callbacks and settlement continue. The account-owned mode preserves the first-party monotonic millisecond nonce and its signed created-at/expiry binding across key changes: `nonce / 1000 == created_at`, `created_at <= authenticated block_time + 300 seconds`, and the ordinary signed 300-second expiry. A key change emits the external `tee.wallet.operational_key` and its authenticated internal ring record class `0x7dfd9dd7fd23d4fb`, sole topic the full canonical Wallet, fields `deployment_nonce:Data32`, `generation:U64`, `migrate_boosts:U64`, `operational_key:Data32`, `owner:Address`, `version:U64=1`, `wallet_id:Data32`. Generation zero marks inert Init; key zero disables external admission. Consumers verify the canonical native source and recompute stable Wallet ID from immutable owner/nonce/mode; no caller-supplied key substitutes for that proof. There is no separate owner spending method.
  For owner-signed `boosts.buy`, `boosts.get_reward`, `boosts.vote`, `boosts.vote_reclaim` and `boosts.withdraw`, preserve an explicitly larger signed receiver reserve subject to the existing minimum `MINING_FUEL`. The unrelated fixed `boosts.propose`, migration commands and `mining_vote.finalize` retain `MINING_FUEL`; `book.eligibility_sync` uses its own native reserve. Other signed forwards use the signed reserve. Automatic credit uses the separate `BOOSTS_CREDIT_FUEL` and its measured sender routes. Native reserve and commercial principal remain separate; see [AVM 1.2 funding](../contracts/AVM12_FUNDING.md). G11 applies to the actual business call and original signed request.

  Wallet Init sends one native deploy to its canonical K1 Boosts in the chosen mode, carrying its stable Wallet ID (legacy public key in the legacy form) as the sole `wallet_key` Data[32] field of the native deploy metadata. This metadata does not change the K1 preimage. The internally deployed Boosts reads the exact field from the validated native deploy body, retains the key and sends the funded ordinary `mining_root.initial_join{wallet_key}` to Root during Init. Root validates the canonical sender, increments level zero and sends its one authenticated ordinary `boosts.initial_joined{effective_epoch,level}` response. Native Init cannot request a callback; later level transitions retain their native callbacks. The unused code-publication copy does not join. Missing, malformed or duplicate key metadata refuses Init. The existing child funding pays the actual Root tariff and both ordinary routes; no separate Wallet message or charge is added. For AVM 1.2 it attaches `BOOSTS_DEPLOY_FUNDING = 26 SHELL` to the child constructor. `WALLET_BOOSTS_FUNDING = BOOSTS_DEPLOY_FUNDING + BOOSTS_INIT_ROUTE` = 28 SHELL covers that constructor and its native paid route. The fixed startup balance is unchanged; savings on the dedicated Root join receiver reserve remain in Boosts as operating funds, not a new commercial fee; use the exact current constants in `tee-market-api` and the measured [AVM 1.2 funding](../contracts/AVM12_FUNDING.md). For an external Wallet Init using published code, also fund the Wallet's own receiver reserve, the delivery fee of that external Init and the account Init fee. Code publication is a separate native operation.
  **Identity-field compatibility.** The historical `tee.wallet.created{pubkey}` is only a reader compatibility event; new Wallet Init publishes `tee.wallet.created_v2{wallet_id}`. Fresh registration publishes `tee.registration_v2` with `wallet_id` (stable identity), while `miner_pubkey` remains the attested public key. Historical `tee.registration{wallet_pubkey}` remains readable. In the existing `market.sell.wallet_pubkey` and internal `wallet_key` fields, the 32-byte value identifies the canonical Wallet. For account-owned role 0x84 it is the stable Wallet ID, not an Ed25519 signing key; for the legacy key-derived role it is the original public key. Readers distinguish the actual wallet form from its committed native Init/state and the versioned `tee.wallet.operational_key` authority event; in that event `wallet_id` is the stable ID and `operational_key` is the current actual public key. Do not treat either meaning as the other or rename existing wire fields silently. A new named field/version requires coordinated program readers.
- **W2.** Lets anyone send SHELL to a contract of the market; every contract of the market applies it (G6, B10). `receive{}` (#19) accepts SHELL from anyone and never fails; a wallet emits `tee.received` for it. A wallet does the same for `wallet.receive`, the standard method of an AVM wallet, with which the bridge pays; it does not read the body of this call. In a
  stream contract it adds to the balance and is not deal money: it emits no `tee.stream.funded` (S7). The seller wallet is the `owner_contract` of the owner binding; it receives the
  earnings.
- **W3.** Stores a miner's registration in its seller wallet only after a passed report and a valid owner binding; the seller wallet applies it when `verified` arrives (scenario 4.2). Registration. `verified{tee, submitter, binding, evidence, expires_at, nitro_epoch}` (#7) only from the three
  verifier contracts' K1 addresses, else `unauthorized`. The wallet checks, in order:
  `submitter` is this wallet, the binding's `owner_contract` is this wallet, its `network` is the
  GOSH DApp id (K1), its `miner_pubkey` equals `tee.miner_pubkey`, and `miner_sig` passes Ed25519
  `verify_strict` over the 220-byte binding digest (T §9.2), else `bad_binding`; for TDX and SNP the
  manifest has `tools.seller.wallet_ed25519` equal to the actual current operational key in account-owned mode (the Wallet key in the legacy form) and
  `tools.seller.tls_spki_sha256`, else `bad_manifest`; for TDX and SNP, `evidence` is `vlek`, or `none` with
  the hash of `tee.hw_identity` (the `hw_identity` of T §22) and `nitro_epoch` both equal to those of the wallet's
  `machine` (W6) or of its `proven_hw`, else `no_provider_evidence`; after a critical `nitro` change the machine needs
  a new deployment answer through `recheck` (T §22). Then it stores `registration = {miner_pubkey, tls_spki_sha256, platform,
  release_id, issued_at = now, expires_at}`, with the `expires_at` the verifier contract computed from its
  actual V6 expiry including collateral and applicable retirement; the wallet has no lifetime of its own,
  replacing any earlier one, and with `none` on TDX and SNP sets `proven_hw` to the one that matched; `vlek` clears it.
  One wallet has at most one registration, so a new miner key replaces the old one. One active mining CVM per trading wallet. Users may create and fund as many independent trading wallets and order as many paid machines as desired; no account-level limit or user identity mapping. Distinct wallets have independent Boosts/Mamaboard/locked NACKL (B §§1–5). No assumption that multiple keys imply separate provider capacity. For a replacement using the same wallet, W1 permits only one unresolved ordinary mining deployment order at a time; original native outcome must be reconciled before another. R2 itself does not impose a user/account cap.
  With `evidence = module`, only from the Nitro verifier contract, else `unauthorized`, the wallet instead checks that
  `tee.miner_pubkey` and the binding's `miner_pubkey` are this Wallet's current operational key in account-owned mode
  (the Wallet key in the legacy form), the binding owner has `dapp_id == account_id`, `network` is the GOSH DApp id
  and `miner_sig` passes as above, else `bad_binding`. For fresh account-owned V2, `submitter` must be this full
  canonical Wallet, and the binding's full `owner_contract` must equal the Wallet's immutable owner. The existing
  callback's `module_wallet:{wallet_id,generation}` must match its actual stable ID and current generation. A fresh
  module registration missing this V2 authority is refused. It then stores
  `module = {operator = the account id of that authenticated owner_contract, release_id, nitro_epoch}`, replacing
  any earlier one, with no expiry, and emits the corresponding verified module-active event (`tee.module.active_v2`
  for account-owned V2). The native submitter is distinct from the immutable module operator; operator identity is
  never inferred from the submitting Wallet's account id. Rotation alone does not revoke a previously valid registration or an already accepted original operation: its original identity, signature, validity, expiry and retirement conditions remain. Existing valid registered work and ordinary settlement continue; new external Wallet calls authenticate the current key. Replacing the contract key is not itself a new attestation or a change to an already accepted signed proof.
- **W4.** Ensures that offers and invoices carry the wallet's true registration, which the book and the stream contract rely on; the seller wallet applies it when it sends `sell` or `invoice` (scenarios 4.3 and 4.4). Offers and invoices. `send` with method `sell` or `invoice` is refused unless the stored
  registration has `expires_at > now`, else `not_active`; for those two methods the wallet itself
  writes its stored registration (bytes 0–112 for #13) as `registration` and, for `sell`, its stable Wallet ID (legacy key in the legacy form) as `wallet_pubkey` into the body (G12),
  over any supplied values. For #13 preserve the list and signature. A short body gives `malformed`. Fresh module answers
  use `send` with `tee.deploy_answer_v2`, refused unless the Wallet stores `module`, else `not_active`; the Wallet itself
  writes its authenticated 112-byte V2 stamp (the existing 72-byte registration, stable Wallet ID32 and generation8)
  and requests its native authority event. The canonical fresh registration, answer and accepted-receipt wire forms are defined by V12.
  Fresh evidence must satisfy its exact current-key proof; an older module registration is inactive for a fresh answer.
  The old Nitro
  `tee.deploy_answer` selector refuses new calls; earlier signed bodies/events remain reader compatibility only. An already accepted pending delivery or disposal may be relayed under the current Wallet signer using its original authenticated outstanding receipt; do not overwrite or reinterpret that original signed identity as a new proof. The Nitro V2 wire and receipt lifecycle are specified in [V12](#53-verifier-contracts-snp--tdx--nitro). The stable Sandbox wire is in [Sandbox Interfaces](GOSH_Sandbox_Interfaces.md) §2.
- **W5.** Lists the business error codes a wallet returns (§3.2): `unauthorized`, `malformed` (a body of another form than G12 fixes), `not_active`, `bad_binding`, `bad_manifest`, `no_provider_evidence`, and `not_covered` only for a separate required business funding obligation (e.g. Boosts under B §5), not for the native affordability of an ordinary signed `send` (W1). AVM alone checks its value, FUEL, callback and other native charges. The wallet must not duplicate that check. A native execution refusal commits no wallet business state or outbound intent; native charges, status and ingress replay follow AVM. When AVM consumes the ingress nonce, a new attempt requires a new signed send. (Owner decision 2026-12-12.)
- **W6.** Accepts the answer to the wallet's deployment order only from the Nitro verifier contract, which checked
  it, so the wallet checks no signature itself; the seller wallet applies it when the answer arrives (scenario
  4.10). `deploy.order.success` and `deploy.order.failure` (#33), with the fields of V12, only from the Nitro verifier
   contract's K1 address (G9), else unauthorized. W1 retains at most one unresolved ordinary deployment purchase, keyed by its original ingress nonce and full module Order destination. Given the authenticated operator from #33, derive K1.order_of(operator) and compare with that destination; do not try to invert the address. R2 returns the assigned nonzero order number as exactly u64le[8] successful native callback body on that original W1 nonce. Verify callback sender equals original Order address, original handler and exact body. Clear only on proved refusal/non-execution or matching W6 success. V12 forwards W4's actual authenticated operator in #33. W6 matches (operator, order) to the R2 success callback and actual original wallet; either may arrive first. Before the R2 callback retain at most one early successful answer from the matching authenticated operator (the largest order number for that operator and actual wallet; R2 counters strictly increase, only one ordinary purchase outstanding). Do not replace the machine until the callback joins the exact number. Ignore early failures for machine state; a later R2 callback that does not match an early success discards that unmatched candidate. On actual successful R2 callback reconcile exact order, then apply matching success once; unmatched answers cannot change state. Retain the last accepted nonzero deployment identity (operator, order), signed TDC1 provider and machine_id_sha256, deployed_at, hardware and epoch from the already verified answer. Ignore delayed older paid answers. A failed deployment attempt leaves the paid order pending. An order=0 success may update hardware/epoch only for the same original operator and uniquely identified provider and machine_id_sha256 from its signed TDC1, preserving the original paid order; the hardware itself may change. Require a strictly later signed deployed_at and nondecreasing nitro_epoch compared to the last accepted certificate for that resource. Exact replay changes nothing; an ambiguous lineage or conflicting equal-time certificate leaves the machine unchanged. No extra fields in #33 beyond its existing verified signed answer. No new ordinary purchase while original unresolved; parallel machines use distinct wallets. No new registry. Emit existing tee.machine fields; seller client uses matching authenticated deploy.success.
  `deploy.order.success`
  ends the order; `deploy.order.failure` reports one failed attempt of an order that stays open (D4).
  Ordinary miner W6 authority and the actual R2 callback join above are unchanged. W1 recognizes the exact canonical daughter R2 schema separately: it requests the existing callback but does not reserve the ordinary W6 pending purchase or assign a machine. The daughter order's signature and custody remain enforced by R2/R7. A daughter uses the native finalized Nitro `deploy.result`/`deploy.daughter.rechecked` authority joined to original paid R2, K3 and R7 under G §3 and V12; its existing authenticated wallet notification is validated but cannot alter ordinary W6 pending, early-answer, or machine state and emits no tee.machine.
- **W7.** Authenticate paid{model_hash,model_name,totals,provider_id} (#16) from the exact canonical Stream DApp as before (else `unauthorized`), totals.amount positive (else `malformed`). The seller wallet forwards the work with `BOOSTS_PAID_ATTACHMENT`, which includes the existing 0.03 SHELL business funding and the immediate Root tap route, and funds accrued Boosts rent from its own balance under B §5. Before paid work, the seller separately funds its Boosts working balance; the responsible buyer/client/seller program periodically checks its own canonical Boosts actual committed free balance covering one future claim liability plus accrued rent and other outstanding obligations, warns its owner before the floor is reached, and checks again before forwarding new work. The wallet owner maintains that working balance; this is not a new commercial payment condition. Existing claim reservations remain liabilities, and reports do not repeatedly fund the future claim allowance. Rent accompanies the first actual Boosts message of the operation: an already-required counts notification, otherwise the paid or owner command itself. Do not send a separate rent-only receive or fund an advance storage window or per-portion deposit. Advance the rent clock only when the wallet commits that funded actual message; a sale or invoice that sends no Boosts message does not advance it. Native refusal keeps actual rent already collected paid and returns the rest under G6; do not add a rent receipt or rollback protocol. If known unable to fund a work delivery, emit tee.wallet.boosts_dropped; no new work queue or retry on an unknown delivery. The same wallet receives authenticated Book eligibility interval notices under B §2 and forwards earned intervals once with the existing Boosts counts path. In fresh provider mode Boosts clips the interval locally, so the existing counts route carries accrued rent but no legacy Root idle-roundtrip attachment.

### 5.8 Seller program (runs in the miner's TEE)

The seller program in the miner's TEE implements these rules; they act in scenarios 4.2 to 4.8.

- **What it is:** The seller's program that trades the miner's tokens.
- **Where it runs:** In the miner's TEE, in the same release as the miner.
- **What it reads:** The events `tee.release.admitted`, `tee.release.retiring`, `tee.challenge`, `tee.verify.result`, `tee.verified`, `tee.registration`, `tee.machine`, `tee.wallet.sent` (P19), `tee.call.failed` (P19), `tee.book.created`, `tee.offer.stored`, `tee.offer.list`, `tee.offer.deleted`, `tee.stream.deployed`, `tee.stream.rates`, `tee.stream.handover`, `tee.stream.funded`, `tee.stream.failed`, `tee.request.closed`, `tee.stream.closing`, `tee.stream.empty_invoice`, `tee.stream.ended`, `tee.params.market` and K4 successful selections with authenticated policy openings (P17), and the miner's status and receipts.
- **What it sends:** Through the seller wallet: `challenge`, `verify`, `handover`, `sell`, `withdraw`, `invoice`, `close` and, to a book, `receive` (P7); to the miner: `POST /v1/attest`, `POST /v1/invoice`, `POST /v1/offer`, `POST /v1/handover`, `POST /v1/infer`, `PUT`/`GET /v1/tool/state` and `PUT /v1/tool/admitted`; to buyers: the answer.
- **In which scenarios it acts:** 4.2 to 4.8.

Rules:

It reaches the chain only through the seller wallet (#18)
and by reading the blockchain over TLS: the contracts' events from a Block Manager of the network (3.1) and the
account check of P7 through the network nodes named in its network settings (introduction). A read of its event view, or of the chain at its start, whose answer does not give what was asked, is repeated after a pause of 1 s, and each further failed read in a row makes the pause 1 s longer, until the lag of its view (P10) passes the bound at which it sends no `sell` (P8); from then on the pause keeps that length. A successful read ends the pauses.

- **P1.** Prepares the keys the miner publishes, so buyers can verify the seller's TLS and wallet; the seller program applies it at start, before scenario 4.2. Start: first read the restored `wallet` tool data (T §6.1); if restored, derive its canonical wallet address and recover its actual live offers, pending deployments and open deals from authenticated native indexed events and current state (P3), including removed models, before the first `PUT /v1/tool/admitted` (P17). On a genuinely fresh start without a restored slot the existing `503 not_ready` behavior applies: send the first admitted body, then read the wallet when provisioned. An unavailable or unknown read is not proof of no restored keys or no obligations; do not advance a destruction mark on that basis; a key predates a critical change when the `issued_at` of its first `tee.registration` does, and a key without a known registration predates every change; this body has the latest `critical_at` that the key of no open deal and of no offer of the wallet predates (P17); create the TLS key at the first start, keep it in its own state (T §10.12), and publish `PUT /v1/tool/keys/tls_spki_sha256`; wait for
  `wallet` (the seller wallet key) and publish `PUT /v1/tool/keys/wallet_ed25519`. `wallet` is the seller's
  tool data `seller/wallet`: the key of the network's standard wallet in that wallet's own standard format. The
   Inference endpoint and model data come from the core's authenticated owner credential scope and actual verified TLS discovery/qualification (T §4/11.3), never Parameters or test profiles.
- **P2.** Config is the authenticated seller JSON object:
   {"address":"<host>:<port>","collateral":<V10 object>,"models":{"<canonical model>":{"<canonical HTTPS endpoint>":{"prices":[input,cached,output],"deals":n,"context_length":null}}}} or the same object with cache_key (hex32) instead of collateral. For ordinary SNP/TDX V5 select either the configured cache_key when supplied or the raw collateral; raw collateral may coexist with cache_key only to supply the original public local handoff appraisal opening (T §6.2/10.13/17; full encoded evidence envelope allowance, unchanged seal bound). Nitro uses the V10 empty collateral. The operator chooses raw or cached on-chain input according to V5 and native limits; provide the raw public opening for local handoff as above.
  `address` is private, ASCII `<host>:<port>` of at most 283 bytes, so that its handover event fits the AVM event limit (S9), where `<port>` is decimal, 1024 to 65535, derived by the seller's client from the address of the miner's operator API, so that each start gives the same port, and the seller program listens on it: `1024 + n mod 31743`, plus 1 if this is not below the API's port, where `n` is u64be of the first 8 bytes of SHA-256(`tee-market/buyer-port` ‖ 0x00 ‖ `<API host>:<API port>`), so it is never one of the ports from 32768 on that Linux takes for outgoing connections; a machine without launch data has 8701, which its release maps (T §3.4); `<host>` is not empty, has no whitespace,
  control byte, `/`, `?`, `#` or `@`, and has a `:` only as an IPv6 address in brackets; it is never part of an offer or a public endpoint field. The miner encrypts it for each buyer (T §10.11). For each canonical model, its entry maps canonical HTTPS endpoints (T §4) to pair settings. context_length is null (derive from actual authenticated provider metadata) or a positive u32 offered limit, not exceeding a known actual provider limit. Missing provider context metadata with no supplied bound withholds offers; never invent it.
   A pair has `prices` or, in their place, `rates`. `"prices":[input,cached,output]` is one row with both write prices equal to the input price and no stated cache times. The full form for a chat model is `"rates":{"cache_short_s":n,"cache_long_s":n,"rows":[{"up_to":n,"prices":[input,cached,write_short,write_long,output]}]}`; `up_to` of the last row is null, which means the offered context length, and any other `up_to` must be below it, else the pair has no offer. A provider's higher price that starts at N input tokens is entered as `up_to` = N - 1 of the row before. The form for a model of any kind is `"rates":{"lines":[{"kind":"<name>","size":n,"variant":n,"up_to":n,"price":n}],"text":{...},"probe":{...}}` with the lines and the text of G3; `<name>` is, by the number of the kind from 0: input, cached input, short cache write, long cache write, output, reasoning, picture tokens in, cached picture tokens in, sound tokens in, cached sound tokens in, film tokens in, cached film tokens in, picture tokens, sound tokens, film tokens, picture, picture in, film, film in, sound, sound in, characters, film area, run time, request, tool call; `size` and `variant` may be left out as 0, and `up_to` as the offered context length for a token line and the largest number for another; `probe` has the members of a probe's request beside its model and its question. One seller offers a model by one pricing method at a time; another method follows when the deals of the former one have ended. Each pair's prices are u64 SHELL base units per million units, cached <= input; seller chooses any such numbers, including zero. No protocol price floor/ceiling beyond numeric range; B §3's 150% historical benchmark affects only Boosts. External clients may suggest prices from actual provider metadata, seller-entered cost and margin; no mandatory default price algorithm, FX oracle, tariff or automatic price change.
     Seller uses configured prices. Each pair's deals:u32 is the owner's requested maximum concurrent sale slots, not a guaranteed capacity; one funded slot reserves one deal's concurrent inference request. Extra requests use only unpromised resources. Zero or omission means no new sale. The measured seller allocates at most the requested value subject to qualified C_local and provider/shared quotas, P8, choosing a simple local order. Reduce/withdraw excess standing slots and reconcile originals, preserve paid obligations. Existing status reports actually applied config_seq, requested, reserved, offered and active counts and limits. Use one deterministic P2 validator in core and seller: exact schema/types, canonical URLs, model ASCII widths, address, price/width and collateral shape. Syntactically valid configured endpoints/models may wait for a usable credential, verified discovery and qualification; no global membership decision. Refusal leaves prior accepted bytes, address and sequence unchanged; an accepted configuration is sealed before applying. A credential/route invalidation stops affected new work without rewriting accepted config or changing original deal terms. Only existing endpoint/model selection, prices, deals and optional context bound; no separate capacity API or registry. The miner refuses malformed replacement with
  `400 malformed` (T §9.4), so the previous accepted `config`, address and sequence stay on both sides. The seller sends `config` through the operator API, `POST /v1/secrets` with `kind = tool_data` and target
  `seller/config`, encrypted to the miner and signed with the operator key (T §9.4); the seller program reads it with
  `GET /v1/tool/data/config` (T §10.4). An accepted new `config` replaces the previous one; after the seller actually applies its sequence, when it changes `address`, the seller program sends a new handover to each deal it handed over that is not closing (P16), so an address change closes no deal. The seller sees the accepted prices in its
   tee.offer.stored events. The seller's client opens the address box of Nitro deploy.success (V10/V12) with its wallet key, or obtains the machine address from the VLEK provider API. It obtains original public collateral for the fresh report from AMD KDS or Intel PCS in V10 form, using the report's actual VCEK/VLEK or PCK chain and authenticated vendor roots. Supply the original collateral in config if the V5 call fits and is funded; otherwise or for reuse, submit V4 through the seller wallet (W1), read its tee.collateral for the exact caller/key/expiry and supply that key. On definitive lasting refusal retry only after the relevant input, policy, capacity or funding changes. On transient refusal use the ordinary P19 retry. Refresh original collateral or cache using the existing P5 registration renewal at halfway through the actual issued term; at renewal require material valid for the fresh V5 report, obtain fresh vendor material if the old earliest authenticated validity endpoint would shorten the next V6 term after applying the recorded release retirement cutoff, if unknown/unusable, or on applicable policy change. If a known validity cutoff is already reached, withhold new authority until refreshed. No new timer. The seller program does not fetch vendor collateral itself.
- **P3.** Lets a restarted seller program continue its deals with the same keys, and keeps it from serving deals
  made with keys it no longer has; the seller program applies it at every start. With the acknowledged sealed state restored
  (T §6.1, §10.12) the keys and valid registration are the same: the seller restores acknowledged protected originals and reads its
  offers and open deals from authenticated native events and account state (P8, P10). Discover Books for known models by K1 and for the wallet's current and historical offers and streams through the existing Block Manager indexed native `tee.book.created`, `tee.offer.stored`, `tee.offer.list`, `tee.offer.deleted`, `tee.stream.deployed`, `tee.stream.ended` events with supported filters and pagination. Check actual event source, canonical Book identity and authenticated current state, including Stream accounts. Reconcile all outstanding obligations including removed models before a destruction-critical admitted message. No new registry, AVM account enumeration, custom index/service or raw block scan. Then resume each deal only within funds reconciled under P10/P18, and
  reconciles exact original unsent/submitted certificates under P19 before any new send. A critical change ends the deals
  of the old keys before new keys come (P17). Only when the keys are lost (a lost disk, a dead machine, a TDX
  miner that stopped without an announced upgrade), the seller program starts with new keys. It serves no
  deal whose `miner_pubkey` is not its `sign`. Only the seller program whose miner key the newest registration of its wallet names withdraws the wallet's offers and closes deals of other keys; one with new keys registers first. Once another key replaced its own, a seller program asks for no registration, makes no offer, leaves the offers and deals of the other key alone and finishes its own deals (P6, P15). Its status then says that another machine is registered for this wallet. Withdraw each offer absent from the current locally authorized endpoint/credential, discovered/qualified models or configured prices. Continue existing deal settlement at frozen terms. Do not hand over or send new private requests for a removed or unqualified route, or an unavailable credential; end affected deals with their last bill (P15) without erasing original unsent certificates/evidence. For this close a route is unqualified when the provider no longer has the model: the discovery of the ready endpoint lists only other models, or the provider answered every member of a probe group of the pair with `404` or `410`. A failed request, a provider that fails or does not answer, any other refusal of a probe, and a pair that waits for its discovery or its probe close no deal. After a failed probe group the pair takes no new request (`503 not_ready`) until a group passes (T §10.9).

  A TDX miner cannot pass its keys (T §6.1, §6.2): from the
  `tee.release.retiring` event of its miner's release (K3) the seller program ends the deals of its keys as P17
  does for a critical change, so that each has its `tee.stream.ended` event before that event's `retire_at`.
  The seller then moves its miner to a machine of the new release, which starts with new keys.
- **P4.** Registers the miner in the seller wallet; the seller program applies it after start and after a `tee.machine` event of its wallet that names its hardware, unless its registration used the same hardware and `nitro_epoch` (scenario 4.2). Its registration used the hardware and `nitro_epoch` of the newest `tee.machine` of its wallet before its `tee.registration`, in the wallet's event order, when that names its hardware by the `tee.verified` events that it read before that `tee.registration`, else those that it used before. Register (4.2): `challenge` (#3); read the nonce from `tee.challenge`; `POST /v1/attest {nonce}`; `verify` (#5)
  with the configured V10 collateral or valid `cache_key` and the owner binding from `GET /v1/status`; all through the seller wallet, with the ingress nonce from the
  time in milliseconds (W1). Its hardware is the hash (T §22) of the `hw_identity` in the latest `tee.verified` event with its `miner_pubkey`
  from its platform's verifier contract (V5), not a submitted claim. The outcome is the verifier contract's `tee.verify.result` event (did
  the report pass?) and the wallet's `tee.registration` event (was it stored?): a registration whose
  `issued_at` is at or after the challenge means success.
- **P5.** Renews the registration before it expires, so the seller never stops selling; the seller program applies it while it runs (scenario 4.2). Renew with the same calls halfway between `issued_at` and
   expires_at, using original valid collateral or a valid cache entry under V5, refreshing only as needed.
- **P6.** Stops an unregistered seller from trading; the seller program applies it to every offer, request and invoice (scenarios 4.3 to 4.5). Without a valid registration: no offers, no admitted requests, no invoices.
- **P7.** For any selected usable model compute the K1 Book address with the flags of its price list (G3). Read the exact native account. If the original funding or deploy has no definitive native outcome, await it before any dependent action or new submission. For an absent account use the fixed START_BOOK attachment for the selected profile and deploy through the existing seller key. For a funded Uninit account reuse the actual prefund and supply only a shortfall to the selected fixed opening funding if needed. For an active account validate its canonical Init. All sellers of a model share its Book (K1), and a Book that cannot pay its AVM storage rent refuses every call. Before each offer, read the native account and first send with a plain `receive` exactly what the Book's money, less the offers' funds that it holds (B2), lacks for that rent up to the expiry of the offer. When a Book in which the seller sells cannot pay a call, the seller fills it up to the opening amount of G8 with a plain `receive` and sends the refused call again when the account can pay. A deal is filled by its buyer (G8). The seller pays for no other contract. Sell only after the actual canonical Init is verified. No START_BOOK contingency, membership funding or listing query. A valid B13 numeric snapshot, not an approval event, is required for sell.


- **P8.** One measured market seller per CVM, one active registered trading wallet; no arbitrary cap on number of compatible endpoints or models. Require successful P13 synchronization and view lag at most the 1,200 s of S5 minus the 300 s in which a wallet message can run (W1); otherwise publish/renew no offer. Offer identity is (wallet, provider, model book). For a configured pair with a valid registration, actual authenticated endpoint grant, verified TLS discovery, usable credential, recent successful qualification (§10.9 T), sufficient native funds and P13 freshness, publish only capacity actually reserved for it. Never authorize a model solely because its API lists it. A ready miner with free slots must start selling. With an accepted config, a valid registration and a usable endpoint it starts qualification of each configured model without further operator action. An old deal or an unresolved deal, endpoint or model never blocks other models. While a configured model is not for sale, `/v1/status` names the reason (T §§9.1, 10.9).
   **Many endpoints side by side.** One miner serves any number of different endpoints at the same time. Of the capacity they share only C_local, and endpoints on one host also share the limit of that host. The unused part of a limit is not a reservation: it never keeps another endpoint from its probe, its offer or its renewal. While C_local has a slot that no reservation, probe or running request holds, each ready endpoint with a requested model that waits for a probe (its first one, the one after a failure, or the one of a renewal; T §10.9) gets one in turn, within the limit of its own host. A group that tests a higher limit leaves free the slots that qualified pairs request within their present limits and have not reserved yet. Without a free slot no probe starts, and no offer ends for that reason before its signed expiry. A pair that is not qualified may run one probe in the slot of its own deal while that deal runs no request. An endpoint that is added, fails or is removed changes nothing in the standing offers and the deals of the endpoints on other hosts.
   Capacity: independently bound the whole physical CVM by T §10.6/§18.8's actual resource-qualified C_local (CPU, RAM, network, connections, pending state and all co-resident work), never by 256/vCPU alone. Allocate all pair/Book reservations from that one common local pool, subject also to each qualified provider/profile/shared quota. Sum of funded standing, unresolved sell, pending deploy and live deal reservations across every pair <= C_local; each provider/shared quota also bounds its own sum. Qualification probes and extra running work consume only actually unpromised local resources. Count each distinct reservation exactly once: funded standing order slots, unconfirmed new sell slots, slots consumed by a pending deploy, live deals; a running request within its reserved deal does not count again. Additional parallel requests inside a deal may use only independently unpromised slots, subject to actual quotas. Do not reuse a single free slot in two different Books. Before increasing a provider's or the aggregate CVM's sellable cap, apply the actual local full-stack qualification and bounded concurrent probes under T §§10.6,10.9,18.8; the existing smaller provider limit must not prevent those non-billable probes from testing a higher safe level. Keep ordinary admissions and offers at the old limit until qualified. Test actual proposed concurrent usage and take account of authenticated RPM/TPM, remaining budget/limits, failure/429 and shared account quota where known. Static max_concurrent and a single passing probe are not proofs of upstream capacity. Multiple keys are not automatically independent quota pools. Known shared capacity is allocated once; generic APIs do not prove exclusivity across independent wallets/CVMs, so do not claim global anti-Sybil or additional verified capacity from keys alone. Do not introduce a global quota registry or external oracle. Unknown capacity is conservatively limited to what is actually demonstrated; stop new offers/admissions on exhausted/invalid quota, and only requalify after evidence of recovery.
   Seller chooses per-pair cap deals under P2, then allocates no more than both it and remaining aggregate qualified capacity. Reserve each new slot before signing or sending sell. Overlapping signed versions must not shorten the B1 replay horizon; use withdrawal and reconciliation for an earlier eligibility cutoff. G10 signs add_slots, slot_backing and exact expiry, plus optional earned interval opening under B §2. B1/B2/B5 consume a whole frozen allotment once per accepted order. A renewal (add_slots=0) cannot increase remaining authorized slots; a new sell can add only newly reserved slots; changing the unit or reducing capacity requires withdrawing the old offer and reconciling its original outcomes before reuse. No increase from lower native costs. Retain reservations for unresolved sell, withdraw, and all old orders until authenticated Book execution/outcome proves the slot no longer orderable and any consumed slot is accounted for. Transfer one funded slot to pending deploy at B5, pending to live on actual init, release on proved failure, or once its authenticated `tee.stream.closing` or terminal close is seen and no admitted request of it runs; do not release at a mere local intent or an event cursor/expiry without reconciled Book orders through expiry. On restart recover all existing/outstanding offers/deploys/deals from authenticated state/events and original sends before new capacity. If capacity falls below already committed amount, withdraw affected offers, do not add and refuse excess new work under actual limits; preserve accepted settlement and release reservations as outcomes resolve.
   Refresh credentials and provider discovery, qualification, quota and registration on relevant changes, real failures and before signed expiry, reusing normal probes/requests. Renew at half lifetime, or earlier at a known readiness/market/registration boundary; a renewal needs a probe only when the pair has served no paid request within the last offer lifetime; withdrawal when eligibility lost. For Boosts, piggyback only a completed verified availability interval of the original offer on its ordinary signed renewal under B §2; no separate readiness provider. An owner-defined cap or apparent number of configured models alone earns nothing. Apply authenticated current provider endpoint/mapping and never send a prompt or secret to a removed/unqualified route. Existing deal prices and native payment obligations do not change. At capacity loss, keep serving only within actual qualified resources and end affected deals (P15) and withdraw affected offers as appropriate. One slot that can serve model A or B may be assigned to either, not simultaneously sold as two slots. P10 admission rechecks actual available resources; the implementation chooses simple allocation order, no new global optimizer.
- **P9.** Fixes how buyers reach the seller and bounds every connection; the seller program applies it to every incoming request (scenario 4.4). Buyer endpoint: HTTP/1.1 over TLS 1.3 with the attested TLS key, on the port of `config.address` (P2), one
  request at a time per connection; a connection has no time limit. A connection keeps its last admitted deal between requests. It is a connection without a purchase before its first admitted request, and again once that deal is over and the miner has ended its answers. When a new connection does not fit the budget of T §10.6, only a connection without a purchase gives way, the one silent longest. If none can, close the newcomer unread. When a new body does not fit, apply the same rule among connections holding a body buffer that have sent no byte since the new body's connection came or got its last answer. If none can give way, return `503 not_ready`. Keep-alive is only an optimization; reconnect uses the existing deal authorization, protected operations requalify their actual new TLS connection under X6. A client gets a connection only with the key of an open deal: it proves the deal's one-time `buyer_pubkey` (C2) in the TLS handshake with a self-signed Ed25519 client certificate, of which only the key counts, and a client that proves none or another key is refused in the handshake, before any request is read. The known keys are those of the deals of this seller wallet and miner key that exist (B5) and have no `tee.stream.ended` event in the seller program's view, so a closing deal still gets its answers of P14, and those of an ended deal whose complete protected package the seller program still keeps for its buyer's acknowledgement (GOSH Sandbox Extensions X6.2). Session resumption and 0-RTT are disabled. The key of a connection is no authority for a request: G2 and P10 stay. Count all accepted buyer sockets before handshake through actual close under T §10.6. A `400` or `413` answer closes the connection. An admitted request runs until the miner ends its answer or the connection to the miner breaks, also after a `close` of its deal. After a failed accept that concerns only that connection, the next accept follows at once; after one for want of a descriptor, buffer or memory, it follows the end of an open connection.
  Headers `Tee-Deal: <stream address, 128 lowercase hex digits>`, `Tee-Request: <n, decimal>` and
  `Tee-Sig: <sig, 128 lowercase hex digits>`.
- **P10.** Admits an inference request from the seller program's own state, and only for a covered request of a valid deal of this seller and the buyer who ordered it; the seller program applies it to every incoming request (scenarios 4.4 and 4.8). The seller program follows in the background
  the events of the books of its models and of its deals: each `tee.stream.deployed` event with its seller wallet,
  the `tee.request.closed` events of those deals, and the `tee.stream.funded`, `tee.stream.closing`, `tee.stream.empty_invoice` and
  `tee.stream.failed` events of each such deal. A deal whose stream has a `tee.stream.failed` event was not created
  (B5): it ends for the slot count of P8 and is never served. It counts a deal only once it has read the deal's
  `tee.stream.deployed` event, and the money of a `tee.stream.funded` event only once it has read that event (3.1),
  in the background. Its view's lag is measured on the guest kernel's monotonic clock since the last read of its event view that brought a block newer than every block of the view's earlier reads. A deal whose endpoint it has handed over is served without a pause while the lag is at most the
  1,200 s of S5 less the 300 s in which a wallet message can run (W1). Further behind, it admits no request of that deal (`503`). It keeps each admitted request through the end of its answer with its certificate even after the deal ends. The seller program keeps the deal until the last running request finishes and then releases its slot. It sends an invoice until the deal has ended (S5) and discards a later one without waiting. While the miner refuses its state with `413 too_large` (T §15), it admits no new request of any deal (`503 not_ready`). An event that does not have the form its rule fixes is skipped, and the other events read with it are applied. If the seller program does not know the deal or has not seen its handover, it waits for the first background read of its event view that starts after the request arrives and finishes. If that read fails, it answers `503 not_ready`. Otherwise it decides from the updated view. A request starts no chain read. It admits request
  `n` of the deal in `Tee-Deal` when: the deal has a `tee.stream.deployed` event in this model's book with this
  seller's wallet and the model is in the profile named by the terms' provider id (P3), else `401`; it has a `tee.stream.handover` event
  and no `tee.stream.closing` event, the seller program is not ending it (P15), and `n >= 1` has not been admitted in this
  deal before, is more than the highest admitted number less 1,024 and less than 1,024 above the lowest admitted number that is running or
  awaiting final settlement (S1), else `410 closed`; the signature is G2 under the deal's `buyer_pubkey`, else `401`; if the body
  sets `max_tokens`, it is at most the deal's `context_length` (the pair's value at the order, which a later
  change of the parameters contract does not touch, S1), else `413`; an operation that the text of the deal does not sell, or a request for which its list has no price, is `400 malformed`; the deal's free money covers the request's cost (G8), with the
  reserve of the body's `max_tokens` (G3), else `402 not_covered` without a certificate. Reserve encoded space in T §10.12 for pending rows and signed calls. Before admission require its P8 reserved concurrent slot or a genuinely unpromised free slot for additional parallel requests within the same deal; atomically reserve actual CVM local resources and provider/global quota (T §10.6). Before consuming n reserve the required seller terminal-record space (including protected-state space for a sealing miner) and provisionally claim the original n, slot and financial exposure against concurrent requests. If terminal retention is unavailable, refuse before admission with receipt-free `503 not_ready` (T §10.6 step 2); on that definitive pre-admission outcome release the provisional claim and do not consume n. A missing reply or unknown outcome is not such evidence. Once terminal retention is reserved, execution-slot exhaustion follows the existing certified busy rule; never overcommit buffers or steal other deals' reservations. On admission record n as used and count the request's cost against the free
  money until a terminal P18 outcome. Pin running, queued and in-flight numbers through P12. Stop admission before any can leave the window. Keep serving within it while earlier lists are pending.
  A failed W1 attempt releases only its own native exposure. Restore P12 before admission. Free an unrecorded number only on proof that neither certificate nor send survives. Hold exposure if evidence is missing. A fresh key cannot resume deals under the lost key. `402 not_covered` is not a failure or a move
  (C1, C4).
- **P11.** Passes the admitted request to the miner unchanged; the seller program applies it after P10 passes (scenarios 4.4 and 4.8). Call `POST /v1/infer` (T §10.6) with the profile whose provider id the deal's terms name (S1), the canonical `model`, `stream` as the request body sets it (always `true` from the buyer client, C0) and `context` (G1, for this stream and `n`); forward the bytes unchanged; retain the receipt through P12 capture.
- **P12.** Bills one deal in the background (scenarios 4.4 to 4.8). Queue every non-probe terminal certificate in completion order, including disconnects and moves (G7). Put answers (1 and 6) in one queue and refusals (3 to 5, at zero) in another. Never mix them in a list. A buyer can submit a refusal first by #14 and invalidate an entire list containing it (S2, S4). The first waiting result of either kind starts one timer for both queues even if another is in flight. Submit each nonempty queue by #13 off the answer path within `invoice_s` seconds by P13. A later row never resets the deadline.
  Send both queues at once when either is full (G12), when twice the queued capped G3 dues with commission reach the G8 usable balance before queued dues, on seeing the first close and at each subsequent completion. Deduct independent exposures once. Recheck on funding and settlement.
  Before seller close, planned stop, key change, handoff, upgrade or registration expiry, stop admission, send queued rows, drain and settle while registered.
  Take up to 1,024 oldest rows per list from one queue at a time. When both are due, send answers first. Send the rest immediately in like lists. Send disjoint lists on schedule while delivery is unknown. Use distinct W1 nonces in wallet order (P19). If the next nonce depends on unresolved wallet acceptance, keep the next signed list ready. Submit when the finalized nonce permits. Its clock keeps running. On silence keep the original call pending.
  After definitive rejection check finalized Stream inputs including #14. For a refusal list rejected with `closed`, discard only numbers the chain proves used. While the deal still accepts invoices, immediately sign and send the remaining refusals in order unless none remain. They pay zero. Never wait for this retry before sending due answers. For other rejected lists drop proven used rows and re-sign the remaining admissible rows immediately. Wait for actual funding on `not_covered` and renewal on `not_active`. Keep the original deadline. At final close reconcile prior commits and write off unaccepted work.
  Keep deal, window, admissions, exposures, numbers, original TMU5s, completion order and times, due triggers and exact signed W1 calls until finalized inclusion or definitive loss. Seal admissions before execution, certificates before deleting receipts and calls before submission (T §10.12). Without sealing keep them in memory. A failed write blocks admission and affected sends. After recovery reconcile calls independently and send overdue work. Apply the latest authenticated N2 period from the original completion. Keep each due trigger until send or settlement.
- **P13.** Keeps the guest clock on the chain's time, so that neither the seller program nor the miner acts with a wrong clock and a short chain outage stops nothing; the seller program applies it at every chain read. At each chain read the seller program sets the guest clock to the time of the read's newest block, in milliseconds, if it has not set the guest clock before or if that block is later than the guest clock; once set, the guest clock is never set back. Between reads it runs on, also through a chain outage, and no other program of the image sets it. The seller program sends nothing to the chain before its first setting succeeds, and it admits no request (`503 not_ready`) before then and after a failed setting until the next one succeeds.
- **P14.** Lists the answers buyers get, so a buyer client knows when to move (C4); the seller program applies it to every request (scenarios 4.4 to 4.6 and 4.8). Answers: `400` malformed, `401` bad signature or unknown deal, `402 not_covered` when the deal's free
  money does not cover the request, `413` larger than the deal admits, `429` busy, `410 closed` for a used
  request number or a closing deal, `503` clock, registration, event view, state store or terminal-record retention not ready (receipt-free before admission). On restoration also process first-close and expiry triggers before admitting work. These answers of the seller
  program carry the error body of T §8.2 with the codes of §3.2: `malformed`, `bad_signature`, `unknown_deal`,
  `not_covered`, `too_large`, `busy`, `closed` and `not_ready`. The
  miner's own error answers (§3.2), such as
  `422`, `502` and `504`, go to the buyer unchanged. Refusal and busy
  answers of an admitted attempt carry their TMU5 certificate (status 3, 4 or 5); the pre-admission receipt-free 503 does not.
- **P15.** Keeps a deal alive while an answer runs and ends it when it is over, so an answer of any length is paid and the rest of the money returns at once; the seller program applies it while it runs (scenario 4.7).
  While an answer of a deal runs, never more than the 1,200 s of S5 may pass between two messages of the seller that its stream contract accepted; when no other message of the seller does it, the seller program sends an empty bill (S2) early enough for this, also when a message is lost or runs its full 300 s (W1).
  A deal in which no answer runs gets no empty bill. Once all its results are recorded, the seller program ends each such deal of its wallet with `close` (#17) when the newest block it has read is more than the 1,200 s of S5 later than the seller's last accepted message, and before that with the last bill (S2) when the deal is closing or P3, P8 or P17 ends it. An unanswered `close` or last bill is sent again until the event view shows the end of the deal.
  Attach only `stream_close_shortfall(state, usable_balance, now)` for required accrued paid-work, Book end and both Wallet deal-ended native effects; the caller separately funds execution of its own close message. If the confirmed balance already covers the effects, attach zero. A rejected underfunded close has not settled the deal; refresh the state/balance and retry the ordinary operation.
  It judges these times by the chain's blocks, not by the guest clock.

- **P16.** Gives a buyer the seller endpoint only after its deal exists, as a fact signed in the TEE.
  For each `tee.stream.deployed` event of its seller wallet whose deal exists (B5) and whose (model, provider id) is currently authorized by the exact local endpoint grant, discovered and qualified under P3/P8, also one that is closing already, ask `POST /v1/handover` (T §10.11) with the stream
  address and its `buyer_box_pubkey`, then send the returned `handover{enc, ciphertext, miner_sig}` (#35)
  through the seller wallet to that stream contract, so original unused seller backing returns under S9. When a new `config` changes `address` (P2), and at each start of the seller program with the same `sign`,
  do the same once for each deal handed over earlier that is not closing: the miner
  encrypts only the accepted address for the seller's actually applied config_seq (T §10.11), and the new `handover` pays nothing back. A deal is handed over once the wallet
  accepted its `handover` call or the seller program read its `tee.stream.handover` event. The seller wallet pays the gas; no address is published.
- **P17.** Maintain the admitted release view and current applicable K4 policy notices from authenticated chain inputs under P13. At startup, each relevant admission/retirement/selection and effective cutoff, send T §10.13 the release IDs, measurement hashes, observed retire_at, actual current transfer_critical_at, destruction critical_at, exact applicable policy selection, authenticated chain_time and exclusive valid_until (earliest known upcoming applicable K3/K4 cutoff, null when none), per T §10.13. At each existing ordinary successful P13 chain observation refresh the installed decision (even if unchanged) while handoff requires authority; the core may wait for the next such observation before export/commit. On failed read/synchronization or unresolved selection clear transfer authority through the same §10.13 socket without changing stored destruction marks. No invented freshness duration. Do this before owner binding and only with a valid P13 clock. Reconcile own actual release identity and every peer under K3; install the current view before export/import, withdraw permission on failed/expired view or a known boundary. Effective transfer policy and observed retirement are never deferred. On a new effective critical change stop new offers/requests under the affected key, withdraw, finish already admitted work, send certificates and end each affected deal with its last bill (P15). Defer only destruction critical_at until the existing deals have ended and withdrawals have their wallet outcome; then apply the new mark, register new keys and reconcile old offers/deals (P1/P3). A newly observed affected old-key deal is ended in the same way. Advance notice permits earlier drain. No handoff of retired or policy-incompatible authority during drain. Consume successful K4 selections and their authenticated opening rather than requiring a second governance transaction.
- **P18.** Core owns actual physical CVM resource admission, shared slots and receipt retention (T §10.6/10.7); seller owns n, P8 offer/deal capacity and P10 financial exposure. Actual co-resident miner/seller/other tools, probes and background I/O share the same finite guest resource budget; no per-provider or per-model independent claim on the same local resource. Release actual request slot at completion, financial business exposure only on finalized S3 or S4 inclusion of that number, proved Stream termination or definitive no-certificate outcome; native attempt non-execution releases only that attempt's exposure while a row is pending, and offer/deal reservation only at its P8 release. Persist certificates as P11/P12. Wallet sends preserve nonce order. No unrelated provider, TLS or chain I/O blocks other deals; no mandated worker/lock layout.
- **P19.** Read the relevant authenticated finalized account state/business event or specified native callback, decide, submit through the existing SDK, then observe the business fact needed for the next dependent decision. No generic final transaction-status or fee-attribution interface is required. Retain the original signed operation identity only where necessary to associate a genuine unresolved business action or recover it after restart; use the existing native history and event reader. Retain the list, certificates and exact signed call until its terminal business outcome under P3/P12; the native ingress nonce, stream and ordered request numbers identify the execution. A non-final transaction is awaited, not classified by an HTTP result, missing event, timer, expiry or method-only heuristic. Do not create a new send with a new identity while its prerequisite native outcome is unknown. That a wallet call never ran is known once a finalized state of the wallet is later than the signed expiry of the call and the history of the wallet, read without a missing part from before its signing, has no `tee.wallet.sent` with its nonce. While a part is missing, the call stays open and is read again. A definitive native rejection is a fact: reread current registration, offer, deal and balance and make the next authorized business decision; for no_challenge or expired_evidence obtain the required new challenge, for not_active obtain current registration, for full/frozen/not_covered wait for actual state/funding change. A malformed, unauthorized, bad_cert, bad_handover or other genuine defect is reported, not blindly retried. Preserve independent operations and actual business dependencies; do not serialize unrelated transfers to match acknowledgments. No per-block retry schedule, guessed fee, or second transaction state machine. External W1 and subsequent internal delivery are distinct native results; use the actual required result, not a fabricated success or failure.

### 5.9 Buyer client

The buyer client implements these rules; they act in scenarios 4.4 to 4.9.

- **What it is:** The buyer's program that turns the API calls of each session into the requests of one deal.
- **Where it runs:** On the buyer's side, next to the buyer's application.
- **What it reads:** The events `tee.offer.stored`, `tee.offer.deleted`, `tee.stream.deployed`, `tee.stream.rates`, `tee.stream.handover`, `tee.stream.funded`, `tee.stream.failed`, `tee.stream.reclaimed`, `tee.stream.closing`, `tee.stream.empty_invoice`, `tee.request.closed`, `tee.stream.ended`, `tee.registration`, `tee.params.tuning`, `tee.params.market`, and its buyer wallet's `tee.call.failed` (G11).
- **What it sends:** Through the buyer wallet, always in the background: `order`, `next`, `refusal`, `close` and `reclaim`; to the seller program: the inference request over TLS; to the application: the answer.
- **In which scenarios it acts:** 4.4 to 4.9.

Rules:

**Backend implementation stage.** Exercise C0–C11 with the existing Rust test buyer, including the native inference path in Sandbox. The reusable production buyer library/SDK and application-facing router are a subsequent stage after the entire market, Miner and Sandbox backend has been implemented and tested.

- **C0.** Lets an application use the market through the standard chat API and the other operations of G3; the buyer client applies it to every call (scenarios 4.4 and 4.8). A call of another operation goes to the seller unchanged as `POST /v1/<operation>` and its answer back unchanged; only an offer whose text has the operation and whose list has a price for the request is a candidate. The client takes a model from one Book at a time and moves to another pricing method when no deal of the former one is open. The buyer client serves the OpenAI Chat Completions API (`POST /v1/chat/completions`) to
  the buyer's application. Every call is one inference request. The calls of one session (C7) are the
  requests of one deal with one seller. `model` names the canonical model; compute its spot order books with that model and each pricing method (K1, G3), and use only the authenticated canonical Book. The body
  goes to the seller unchanged, except `session_id`, which only selects the deal (C7) and is not sent, and `stream`: the buyer client always sends `"stream": true`, so every answer
  has a first token. When the application asked for streaming,
  the stream comes back to the application unchanged; when it did not, the buyer client collects the stream and
  returns one Chat Completions JSON answer to the application. A terminal stream error then goes to the application
  as an error answer: the error object of that event as the body, with the HTTP status of the certificate's `code`.

It reaches the chain through the buyer wallet (#18) and by reading the blockchain. Offer choice (C1) is a buyer-client rule: the book accepts an order for an unexpired offer identified by seller wallet
and provider id, subject to B4.

- **C1.** Chooses one offer for a new session as a router does: mostly by price, preferring reliable offers and pausing failing ones; the buyer client applies it before every `order` (scenarios 4.4 and 4.6). The current offer for each (seller wallet, provider id) in the book is its latest `tee.offer.stored` unless a `tee.offer.deleted` with the same seller wallet, provider id and `signed_at` deleted it. From the unexpired verified offers in the model's canonical Book that match the buyer's endpoint/model filters:
  1. History. Read the book's `tee.request.closed` events of the last `RANK_WINDOW` (the current value of the
     parameters contract, N2) in the background. The choice never waits for them. Verify each B6 report once. Count each row at publication time. Assign each result to its
     offer by matching the event's `stream` to that stream's `tee.stream.deployed` event in the same book and
     taking the seller wallet and provider id from the deal's terms (B5, S1). A failure is one of the list of §2 ("failure"); a `code` in neither of its lists is not
     a failure. Every result comes from the list or refusal that the seller's TEE signed, so the seller cannot change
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
     not fail. An offer without history counts as the median rank of the model's other offers (every median of C1 is, for an even number of values, the mean of the two middle ones). Note for the
     owner: a seller can buy from its own offer to raise that offer's rank, as it can for its paid work (M4).
     Its successful requests dilute the failures of that offer and cost it only the fees, the commission and
     the cost of that offer's provider.
  3. Pause. An offer whose failures over the last `RANK_WINDOW` are far worse than those of the model's other offers
     (`PAUSE_THRESHOLD`) gets no new sessions until it recovers, except from the recovery share below.
     If that pauses every offer, use them all.
     Speed. Of the offers that are left, a slow one gets no new session while another is left, except from the same
     share. An offer is slow when the window holds at least `min_requests` of its speeds (step 6) and their
     median is below the minimum speed that the application may set or, unless the application set an order of
     step 6, when `ratio_percent` % of it is at most the median of the same medians of the model's other offers that
     have as many speeds.
     Recovery. One small share of the new sessions (`RECOVERY_SHARE`) is kept for all the offers together that the
     pause and the speed leave out, so their recovery can be seen.
     Steps 4 to 6 first choose an offer X among the others. With the chance `RECOVERY_SHARE` the session then goes
     instead to one offer drawn at random among those left out whose comparison price is not above that of X; if there
     is none, X stays.
     `PAUSE_THRESHOLD` and `RECOVERY_SHARE` are the current values of the parameters contract (N2).
   4. Compute each eligible candidate's comparison price: what one typical request, the same for every candidate, costs at its rates; for a request that states its own work beside tokens, this request. It is the exact sum of the G3 amount at the lines of the request's length, without its division and rounding; an offer whose last `up_to` is shorter counts with its last lines, as G3 says. For this comparison a write price below the input price at the same length counts as that input price, since a provider without cache writes reports none. The typical request is `TYPICAL_REQUEST` (§6), which excludes no offer. The buyer may state another one instead: its input tokens, how many of them are read from the cache, written short and written long, and its output tokens, with at least one input token of none of these three kinds and at least one output token. The buyer's filter then also excludes every offer whose context_length is below the input plus the output of this request. Only an offer whose every price is 0 has a zero price; any other one counts with at least 1 millionth of a base unit.
   5. Default choice: if any eligible candidate has zero price, restrict to zero-price candidates and choose highest rank, with private random tie break. Otherwise draw one candidate (not a distinct price) with weight 1/price², take its price, then choose highest rank among candidates at that price, with private random tie break.
  6. The buyer may instead set the buyer client to sort offers: by price (lowest first), by speed (highest median
     `1000 × output / generation_ms`) or by latency (lowest median `first_token_ms`), both medians over the
     offer's own status 1 and 6 events of the last `RANK_WINDOW` (item 1), a speed only at a
     `generation_ms` above 0 (T §12.3). Offers without the relevant median come last. On an equal
     value the offer with the higher rank comes first, and the client takes the first offer of that order. Among offers
     equal in both, it chooses one at random, as in step 5.

  Use only unexpired funded offers of the exact canonical Book with valid W3 and G10 signature. Open the full canonical endpoint from the authenticated Book event and its endpoint part. Check the endpoint digest, the price list digest, the remaining funded slots and the expiry. The buyer independently chooses permitted/excluded endpoints or exact DNS origins (parse the URL, compare exact host/port, not substring, suffix or display brand), model, price, rank and context_length. Apply the buyer's filter before ranking/selection including zero-price, all-paused and recovery choices; no fallback to excluded endpoints. No global provider or pair catalogue. Optional provider metadata may be supplied by buyer-local sources as informational data, not a market authorization. A TEE-only choice additionally requires X6 evidence and live qualification; plain TLS is not a protected claim. The actual endpoint is displayed without its compact native hash. Existing deal must retain that exact endpoint; reselect/order rather than substitute it. An application may read the authenticated orderable offers and explicitly select one offer with its actual identity and expected terms. Such a purchase is not subject to the automatic ranking/draw or pause preference, but is subject to the same eligible-offer, policy, canonical Book and C2/X6 verification requirements. A direct purchase does not substitute a different offer or silently accept changed prices/context.


- **C2.** Orders a deal with its first money and checks it before any prompt is sent to it; the buyer client applies it after C1 (scenarios 4.4 and 4.6). Send `order` (#11) through the buyer wallet with the selected offer's seller wallet and provider id, a fresh one-time Ed25519 `buyer_pubkey`, a fresh one-time X25519 `buyer_box_pubkey`, whose private keys it stored first (C9), and the
  offer's `rates` (B4), attaching the deal money
   for the G3 deposit of one million tokens at the highest token price of the offer, independent of context length.
   Without token lines bring the G3 price of the requested units. Add the commission on that principal and the distinct
   G6/G8 native costs once (opening, invoice report and any payout). The Book tariff is separate. No duplicate per-request rent or epoch charge. The buyer client first reads its
  `tee.stream.deployed` event, found by `buyer_pubkey` (3.1), recovering original handover_backing from authenticated successful Init or the B5 retained failed/in-flight record; verify its reconstructed K1 address; it checks the emitting book's model and the terms' seller wallet, provider digest and full canonical endpoint opened from S1, `miner_pubkey`,
  `tls_spki_sha256` and the `rates` of the deal's `tee.stream.rates` event against the offer, and the seller wallet's latest `tee.registration` event (valid, with the
  offer's miner key and TLS hash). A deal that fails the check is closed (C6) and never used. Verify its `buyer_box_pubkey` against the order.
  A `tee.stream.failed` event of its book for that stream means that the deal was not created: the buyer client sends `reclaim` (C6) and chooses again (C1) without that offer (seller wallet, provider id) for the rest of the call, and no failure is counted for that offer.
  A `tee.call.failed` event of the buyer wallet for that `order` means that the book refused it (B4). The buyer client chooses again (C1) without that (seller wallet, provider id) for the rest of the call, and no failure is counted for that offer.
  The deal is ready once the buyer client has read its `tee.stream.handover` event; until then no request uses it. Verify
  `miner_sig` under the deal's `miner_pubkey` over the digest of T §10.11 and decrypt with the one-time X25519
  private key and the same HPKE suite and `info`. Accept only an ASCII `<host>:<port>` endpoint in the form of P2.
  A deal may have more than one `tee.stream.handover` event (S9): use the newest one.
  A void handover (T §10.11) means the buyer's own key was bad: close the deal (C6) and order again with fresh keys.
  When no call of the session waits for it any more before it is ready, close the deal in the background (C6), without
  sending a prompt; the next call of the session chooses again without that offer (C1). Automatic funding uses the existing target. For a manually funded purchase, the buyer uses the exact caller-selected positive deal_money instead of the automatic target, plus only the existing separate approved tariff/native message attachments. B4's minimum and other admission rules still apply. Do not increase the caller-selected funding or authorize another funded order without an explicit purchase.
- **C3.** Sends the prompt only to the TEE seller of the deal; the buyer client applies it to every request (scenarios 4.4 and 4.8). Connect with TLS 1.3 to the deal's newest decrypted `address` (C2), pin the leaf SPKI to the deal's `tls_spki_sha256`
  from its `tee.stream.deployed` event, checked in C2, prove the deal's `buyer_pubkey` in the handshake (P9), and send
  the inference request with `Tee-Deal`, `Tee-Request` and `Tee-Sig` (G2, P9); otherwise do not send the prompt.
- **C4.** Passes errors to the application and moves to another offer at once only when the current offer cannot serve before the first token; the buyer client applies it while it waits for an answer (scenario 4.6). Before the first token, `429` or a failure (§2) moves the session. The buyer client waits for the
  first token, an error answer, a broken connection or the end of the deal (S5); no time ends the wait, because a seller that still works on the request is paid for it (G7). Every call has a first token (C0). A terminal stream error before the first token moves or not by the `code` of its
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
  `n`; nothing is paid for it. S2 and S4 share the same used numbers.
- **C6.** Gets the buyer's money back when a deal is no longer used; the buyer client applies it in the background on a move, at the buyer's request and after the seller's silence of S5 (scenarios 4.6 and 4.7). The buyer client sends `close` (#17) at once when it moves the session to another offer (C4),
  when the buyer closes the session, when a deal fails the check of C2 or is left without its handover (C2), and then
   leaves the end to the seller's last bill, which returns the rest at once. When no answer of a deal runs, closing or not, and the deal's events show that the seller was silent for more than 1,200 s (S5), its `close` ends the deal: the newest of `tee.stream.deployed`, `tee.stream.handover`, `tee.request.closed` and `tee.stream.empty_invoice` counts; `not_expired` means that he was heard again. Original buyer/seller entitlements follow the actual native balance and source allocation, without an additional receipt or fixed five-day monetary reserve, and no unconditional refund of all funds to buyer. A
  deal that anyone closed or ended is dropped, and its session starts a new deal at its next call. After a restart the buyer
  client resumes its deals from its disk (C9) and closes every open deal of its wallet (found by `buyer_wallet` in
  `tee.stream.deployed`) whose keys it does not hold. For each `tee.stream.failed` event of such a stream without a
   `tee.stream.reclaimed` event it sends one `reclaim` (#42, B14) after authenticated failed Init, with the original counter, exact S1 opening and emitting Book model hash. Verify reconstructed K1 address and original backing/payer record. The events alone do not carry handover_backing. Wait for the native result before a dependent action; no internal payout-counter tracking or iterative reclaim for ordinary W2 legs.
- **C7.** Maps each call to its session as a router does, so one session stays with one seller and its provider cache stays warm; the buyer client applies it to every call (scenarios 4.4 and 4.8). The session key is the application's `session_id`: the body field `session_id` or, without it, the
  header `x-session-id`. Without either, the key is the SHA-256 of the first system or
  developer message and the first non-system message of the call, as parsed and not as sent. One session key maps to one open deal of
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
- **C10.** In the background use the authenticated actual Stream balance and G8's one shared calculation with seller admission. Count only distinct admitted but not settled business amounts not already reflected in that balance and the explicit native costs of required effects. Before dispatch persist stream and number with the C9 increment. Keep this exposure and any received certificate across moves and restarts until reconciliation. An admitted request counts from its admission until its terminal outcome: finalized S3 or S4 inclusion by stream and number (B6), proved Stream termination or a definitive no-certificate answer (P18). When free money falls below the cost of one G3 request at the deal's full reserve, restore free money to the C2 principal with its commission, invoice report and applicable payout funding. For work sold solely in its own unit use the requested work at the deal's rates. Send only the positive difference. A request whose reserve exceeds the available money follows P10 even at a fully funded target. Observe the actual native result of each preceding dependent top-up before another. No synthetic rent per funding/request, duplicate epoch cost or new fee ledger. No next inside a request or to a closing deal. The automatic background funding target applies only to automatically funded deals. For a manually funded deal, send next only on the caller's explicit request for the exact incremental deal amount, with the existing separate approved tariff/native message attachments and existing dependent-action reconciliation. Do not automatically fund an uncovered request; report the existing admission/error outcome. All G8 and S3 rules and C6 closure obligations remain unchanged.
- **C11.** Keeps every chain read out of the request path; the buyer client applies it while it runs (scenarios 4.4 to 4.8). The buyer client follows the events it reads (§5.9) in the background by 3.1, for the books of the models in
  use, its deals, the sellers of its offers and the parameters contract; a request never reads or writes the chain itself. The waits that
  remain are named once each: the order and the endpoint handover of a new deal, two blocks, at a session's first
  call and at a move (C2, C4), and the wait for the seller program's background view (P10).

### 5.10 Parameters contract

The parameters contract implements these rules; the seller program and the buyer client read its events in scenarios 4.3 to 4.9.

- **What it is:** The one contract holding buyer tuning, native market economics and the approved Book code selection. No providers, pairs, model registry or membership revision.
- **Who deploys:** GOSH multisig under K1/K2, once.
- **Who calls:** GOSH multisig set_tuning (#25), set_market (#27), set_book_code (#47); anyone receive (#19).
- **What it stores:** tuning and market. The approved Book selection is the existing native ring event, not a second stored registry.
- **Events:** tee.params.tuning and internal tee.params.market / tee.params.book_code.

- **N1.** Only the GOSH multisig may change tuning/market or approve Book code; unauthorized attempts have no effect.
- **N2.** Exact current numeric state:


  - `tuning`: one JSON object with exactly these fields, all unsigned integers:
    `pause_threshold` = `{"min_requests", "ratio_percent", "margin_points"}`, where an offer is paused when, over the
    window of C1, it has at least `min_requests` requests and its failure share is at least `ratio_percent` % of the
    median failure share of the model's other offers and at least `margin_points` percentage points above it
    (`PAUSE_THRESHOLD`); `recovery_share_percent`, at most 100 (`RECOVERY_SHARE`); `rank_window_s`, at least 1 (`RANK_WINDOW`, in
    seconds). All are u32.
  - `market`: the values the books and their stream contracts apply, one JSON object with exactly these fields, all
    unsigned integers: `offer_lifetime_s`, at least 1, u32 (B2); `invoice_s`, 1 to 60, u32 (P12); `commission_bp`, at most 10,000, u32 (G8); `referral_bp`, u32 in 0..10000 (X7), initially zero. The object also carries `book_keep` and `top_up`, u64 SHELL base units, in the six-field encoding (N5). They are the fixed B10 values `BOOK_KEEP` and `TOP_UP` published by the GOSH multisig under N3. Both start at zero. Zero `TOP_UP` disables the transfer.


  Starting state, set by init: `market` =
  `{"book_keep": 0, "commission_bp": 50, "invoice_s": 60, "offer_lifetime_s": 20000, "referral_bp": 0, "top_up": 0}`, and `tuning` =
  `{"pause_threshold": {"margin_points": 5, "min_requests": 10, "ratio_percent": 200}, "rank_window_s": 1800, "recovery_share_percent": 5}`,
  the starting values of §6. `init` emits `tee.params.tuning` with the starting tuning.
- **N3.** set_tuning{tuning} (#25) and set_market{market} (#27) replace the respective complete N2 object after exact schema/width/bounds and event checks; malformed or unauthorized calls have no effect.
- **N4.** set_tuning emits tee.params.tuning. At Init and set_market publish numeric market as specified below. `set_book_code{code_hash,selected_code_id}` (#47) uses the existing compact ABI JSON encoding, both fields exact lowercase 32-byte hex. The GOSH multisig-only call publishes the approved pair atomically as `tee.params.book_code` in the same internal event ring, keyed by the full K1 Parameters address and standard hash_u64_le of the exact event name. Book uses the latest event visible in its native snapshot (K4), not an off-chain notification. No provider/model/Book membership publication.


  At `init` and on `set_market`, publish the current `market` as the internal event `tee.params.market` in the
  global ring (§3.1), keyed by the full K1 parameters contract address and event class `0x0fdd0f8eb92c016d`
  (`hash_u64_le` of the UTF-8 event name). For a contract call, the latest event visible in the message's AVM
  snapshot governs (B13). That snapshot uses the reader's block-start state and committed thread references,
  so writes in its own block or in a newer unreferenced block are invisible.
- **N5.** N3 uses existing method IDs and one ABI bytes wrapping exact UTF-8 JSON, which the sender writes in compact encoding. Sorted keys, standard JSON escaping, exact integer lexemes, no duplicate/missing/extra fields; white space between the tokens is accepted and not stored; actual 500-byte event bound. The numeric market ring keeps its six-field encoding (N2). The reader requires exactly these six names in sorted order and checks their types, widths and bounds. No provider credentials or endpoint catalogue in Parameters.
- **N6.** Errors: unauthorized, malformed, actual native funding/limit refusal where applicable.
- **N7.** Not used.


### 5.11 Order contract (`miner.order`)

The order contract implements these rules; it acts in scenarios 4.1 and 4.10.

- **What it is:** The contract of one module operator that takes orders for a machine with a miner.
- **Why it exists:** A seller orders its machine on chain against a set price, and the module operator's deployment
  module needs one place to read its orders from.
- **Who deploys it, and when:** The GOSH multisig, once for each module operator, by an internal message into the GOSH DApp (K1, K2); this admits the module operator.
- **Who calls it:** A seller wallet: `order` (#30); its module operator: `set_hosting` (#31), `transfer` (#34), `admit` (#2) and `retire` (#40); at the GOSH multisig's order contract also the contract with the deployer and miner code: `admit` (#2) and `retire` (#40); the GOSH multisig: `lock_code` (#41) locks its code (K4); anyone: `receive` (#19).
- **What it stores:** `hosting` (R1), `orders` (u64, the last order number), `admitted` (the
  admitted miner release ids, each with its `retire_at` once retired) and `code_locked` (K4). The complete indexed
  MinerOrder encoded account state is bounded to 1,048,576 bytes (1 MiB); this is its durable state limit, separate
  from the native execution-memory and patch-output limits.
- **What it sends:** The change of an overpaid order to the ordering wallet (R2), and the money of the orders to
  its module operator on `transfer` (#34).
- **Which events it emits:** `deploy.order`, `miner.order.hosting`, `tee.code.selected`, `tee.code.locked`.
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
  keeps them deployable by R1 and R6. An unservable paid order stays open until a module release can serve it (D4). A miner order whose release the module image no longer has gets the current miner release of that image (T §22). There is no per-user or per-payer server-count limit. R2 payment alone is not a miner registration; simultaneous mining uses independently funded trading wallets (W3/W6). External clients may group wallets without a protocol identity registry. order{provider, release_id} (#30) from any wallet: provider is the number of an entry of `hosting`, else `unknown_provider`; `release_id` is 32 bytes in `admitted`, else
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
  its rule's fields. Only ordinary internal messages may invoke `order`, `set_hosting`, `transfer`, `admit`, `retire` and `lock_code`. An external caller is `unauthorized` even at the authorized address. A flagged G11 callback goes separately to its designated handler, including the answer to the contract's own R7 turnover notice to K3 (`miner.order.transfer`). `lock_code` and `receive` have `{}`. A missing, duplicate or unknown field or wrong encoding is `malformed`.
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
  contract with the deployer and miner code and `tee.module.active_v2` of its own account-owned Wallet (the legacy
  event remains readable) (D1).
- **What it sends:** Through its own standard Wallet, whose current operational key is the enclave's module key:
  `challenge`, `verify` and `tee.deploy_answer_v2` (#32); to the
  hosting provider's console: the calls of its console plugin (T §22).
- **In which scenarios it acts:** 4.10.

Rules:

- **D1.** Takes deployment orders only from the chain, read the way the seller program reads it, so an order needs
  no connection to the module and no new mechanism; the module applies it while it runs (scenario 4.10). It runs an
  order only once it has read its `deploy.order` event from the order contract computed below (3.1). The module
  computes its module operator's order contract from the `owner_contract` of its owner binding (K1, T §9.2) and takes
  orders from no other contract, and none before it is bound. For fresh account-owned deployment, the operator
  (GOSH EMAV2 in the GOSH-operated lane) is the immutable full owner of a distinct canonical module Wallet. Its
  normal owner quorum installs the enclave's actual operational public key by the existing W1 setter; the funded
  module Wallet then submits the native challenge, attestation and answers itself. The module's stable Wallet ID is
  not the operator ID or its changing signing key. The original signed owner binding and verified native authority
  must identify that same immutable operator. Wait for finalized `tee.module.active_v2` before new work (V8/W3).
  It follows that contract's `deploy.order` events and the `deploy.result` events from a Block Manager of the network (3.1). Replacing a Wallet operational key does not close an accepted order or change its operator/order identity. Previously accepted signed delivery or disposal retains its original authenticated pending receipt; terminal confirmation removes only that exact receipt, and an identical retry cannot double-settle. New external actions authenticate the current key. The module follows the same events
  in the background, as the seller program does (introduction, P10), from the order contract's deploy on. A failed read of these events is repeated. An open
  order is a `deploy.order` event with no success `deploy.result` event of the same module operator and order number. Each
  module operator runs exactly one serving module instance as an operating rule; it runs one attempt of an open order at a time
  (T §22). TLS to each listed Block Manager terminates inside the enclave (introduction, 3.1), so the parent relay
  cannot invent orders. It also follows the Nitro verifier contract's K4 successful selections and authenticated policy openings and `tee.verifier.times` events:
  it exits, so that its restart makes a new key, when a passed critical
  change has an `effective_at` later than its start, the newest block time of the first event view it accepted, and answers `POST /v1/attest`, through which it
  registers (V8), only while its event view, whose lag it measures as in P10, is at most that contract's current
  `challenge_s` (V11) behind, else `503 not_ready` (T §22): a report answers a one-time number of at most that age. It
  checks the current view before entering attestation processing and again before it responds. It also exits, so that its restart
  makes a new key, when the latest `tee.release.added` (K3) of the contract with the deployer and miner code names a
  module release other than its running image.
- **D2.** Answers resolved attempts through its own wallet with a signature made in its TEE, so the Nitro verifier
  contract can check the answer without trusting the module operator; the module applies it when a deployment ends (scenario
  4.10). It signs the answer of T §22.6 with its module key and sends the account-owned `tee.deploy_answer_v2` (#32) to the Nitro verifier
  contract with `send` (#18) of its canonical Wallet, authenticated by the current operational key, with the ingress nonce from the
  time in milliseconds (W1). After a successful `recheck` (T §22) it sends the same way a success answer with
  `order = 0`, `attempt = 1` and `wallet` = the wallet of the order that delivered the machine; it sends it
  once, D3 does not resend it, and a restart drops it. A process restart
  creates a new module key. In the account-owned form the same immutable operator uses its existing owner quorum to replace the operational key on the same canonical Wallet, preserving funds and accepted operations. New module evidence binds the actual new key to that stable Wallet, while an accepted original answer remains in its exact outstanding receipt until ordinary settlement. Historical key-derived module addresses remain readable but are not a fresh operational route. Delivery requires funded native execution and reconciliation; each answer is initially sent once and retried only as D3 specifies.
- **D3.** For the original operator, order, attempt, wallet, answer digest and native W1 identity use the events and the state of the accounts (3.1). On restart derive prior module Wallets from authenticated `tee.module.active_v2` (or historical `tee.module.active`) and observe the relevant finalized business state/events and the specified native callback where needed. Await native finality or definitive rejection of unresolved native effects; no local deadline, missing event, speculative upper-bound timer, method-only match or new journal may determine their status. A succeeded Nitro execution and subsequent W6 are distinct native facts; never send a new answer merely because W6 has not appeared. A new eligible business attempt follows an actual native result and the exact authenticated provider resource/cleanup history. Retain actual success certificate and resource identities. Do not require a separate durable transaction-status API, common cut or fee reconciliation. Use existing finalized business state/events and native callbacks under M G6/P19.
- **D4.** A miner's order stays open until success. Attempts on an undelivered sandbox order end when the console itself refuses, when a repeated attempt fails at the same step for the same reason, or when the time since the payment exceeds the ordered time. The order is then closed with the reason and refunded. The module then frees the machine, the seller program frees the slot, and the customer's client closes the order and returns the reason and the refund. These refusals are 400, 401, 402, 403, 404, and 422 with the invalid fields named, except at an image upload, which a full account refuses in the same way. A local rejection of the request, plan or credential or a missing release or provider does not end an order by repetition. A console error never stops, deletes or closes a delivered sandbox or miner or ends its order. A request without an answer (none, a broken one, 408, 429 or 5xx) is no failed attempt and neither sets nor clears the comparison.
  Progress is conditional on D3; the module applies this rule after each reconciled failure answer (scenario 4.10). After the first finalized failure of a miner or sandbox order, that order waits one second, after the second two seconds, and after failure N it waits N seconds. The module counts the order's failed attempts from finalized answers, including after a restart. The pause delays only that order's next attempt. Other orders and their answers proceed. D3's applicable provider and business eligibility still applies.
  Each order's initial attempt or startup recovery waits for active module registration; after that
  order is initialized, subsequent retry attempts do not wait for registration to remain active.
   Submit an initial answer once. After a definitive native rejection reread eligibility and current registration/funding and take the authorized D3 decision. A genuine W4 not_active requires current registration; a genuine malformed/unauthorized/bad_answer or evidence mismatch requires correction, not retry by waiting. A non-final result is awaited.
  The next attempt reuses what the failed attempt left: the machine it named,
  deployed onto as an existing machine of the module operator's account (T §22), or a new machine when the
  failed attempt left none, the console refuses it, it is due for deletion or the attempt ended with
  `measurement_mismatch`.
  A mismatch machine is deleted and the next attempt orders a new one; a failed shutdown (`stop`)
  also forbids reuse of that machine, so an unconfirmed stop cannot send it back into service.
  A machine on a host the policy does not admit is stopped and deleted. Its replacement follows the growing pause (T §22.2). A second such host in succession ends an undelivered sandbox order under D4. The module deletes unused machines and old images to prevent
  failed attempts from leaving costs with the module operator. After the failure answer and before the next attempt, it deletes
  each machine it will not reuse, including one the console refused, and the old images left by failed attempts,
  including those on a reused machine. Up to 16 failed or unconfirmed deletions of this order, oldest first,
  are reported in the next attempt's signed answer. All are repeated until confirmed,
  even after success. After a restart of a successful order, label discovery recovers all machines and images
  except every delivered resource whose ID matches any authenticated success result's
  `machine_id_sha256` or `image_id_sha256` for that resource kind, including deletions omitted from
  the bounded list (T §22.6). Each attempt is numbered in
  its answer (T §22.6).

### 5.13 Updating a live market

GOSH applies these rules when a new release of the market replaces the running one. The network itself, its nodes and the
AVM, is updated by its own team under the AVM specifications and is not a part of these steps. A release is what GOSH publishes together:
contract versions, a deployment module, miners and daughters (K3), and the programs of sellers, buyers and tenants.

Rules:

- **U1.** Gives each part one way to change. The GOSH multisig moves the verifier contracts, the contract with the
  deployer and miner code, the order contracts and the mining root contract to a new version (K4). It approves the Book
  code, and each Book moves itself (K4, N4). A Wallet moves only by its owner, and its Boosts only through that Wallet
  (W1, K4). The GOSH multisig adds module, miner and daughter releases (K3, GOSH Sandbox Extensions X3); each module
  operator starts the new module (D1, D2), and each seller moves its miner to a machine of the new release (R2, T §6.2).
  A contract without an upgrade handler never changes at its address (K2): the stream contract, the mining proposal
  contract, the parameters contract and the Sandbox Order and Service contracts. A new version of the stream contract or
  of a Sandbox contract is a new package, which the next Book version (K2) or daughter release (GOSH Sandbox Interfaces
  §3) names. Only deals and leases created from then on use it; earlier ones end with the code, address and terms with
  which they started. The methods, fields, bounds and events of the parameters contract stay as they are; a value that
  has no field there is a constant of the next Book version. The mining root keeps its proposal package (Vote §1).
- **U2.** Orders the steps, so that no part meets another one that it cannot use. A step starts only when the condition
  of the step before it holds in finalized chain state; elapsed time never replaces the condition. A step that changes
  nothing is skipped.

  | Step | Who does what | Condition for the next step | Step back |
  |---|---|---|---|
  | 1 | GOSH publishes the contract versions, the new fixed packages and the programs. Nothing that runs changes (K2). | Each published code has the hash proved under U6. | None is needed. |
  | 2 | The GOSH multisig moves the contract with the deployer and miner code, then the order contracts, then the SNP and TDX verifier contracts (K4). | `tee.code.selected` of each contract names the new code. | The previous versions, in the opposite order. |
  | 3 | The GOSH multisig moves the mining root contract and lists the new Boosts code beside the previous one (B §5, Vote §5). From now on owners may move their Wallets, each before its Boosts. | The new Boosts code counts (B §5). No step waits for an owner. | The previous version and list. |
  | 4 | The GOSH multisig approves the Book code (N4). | `tee.params.book_code` names it. No step waits for a Book. | `set_book_code` with the previous code. |
  | 5 | The GOSH multisig adds the new releases (K3), which ends the running modules (D1). | The verifier contracts and the GOSH multisig's order contract hold the new releases in `admitted`; the events alone do not prove it. | `add` of the previous releases again and a start of the previous module. |
  | 6 | Each module operator starts and registers the new module (D2, V8), without its account credentials (T §9.4). | `tee.module.active_v2` names the operator, stable module Wallet and the new release. | As for step 5. |
  | 7 | The GOSH multisig moves the Nitro verifier contract (K4). | Its `tee.code.selected` names the new code, and the registration of each module counts under it (V8). | The previous version. |
  | 8 | Each module operator makes its order contract admit exactly the miner releases that its module image carries (R6, U5) and sets `hosting` (R1). The GOSH multisig allows the daughter orders (GOSH Sandbox Extensions X3). Then each module operator gives its module the account credentials. | The order contracts admit only releases that the images carry, and the first paid order has its `deploy.success`. | As for step 5, until a module has its credentials; from then on, another update. |
  | 9 | The GOSH multisig retires the previous miner and daughter releases, with `retire_at` announced in advance (K3), and then takes the previous Boosts code off the list (B §5). | `retire_at` has passed. | A later `retire_at`, until it has passed (K3). |

  A paid order that arrives between steps 5 and 8 waits (R2, D4). A verifier contract moves only when each open Sandbox
  lease has ended or its daughter and its tenant can open the new selection (K4); a critical change does not wait for them.
- **U3.** Keeps what users have. An update changes no address, balance, offer, deal, failed deploy, machine order, lease,
  registration, vote or locked NACKL; each goes on under the terms with which it started (K4). An account may skip
  versions, so each version of a package reads the state that every earlier version wrote. A user starts the new programs
  and moves the Wallet and then its Boosts; a seller also moves its miner before the old release is retired. A Wallet or
  Boosts whose owner never does this keeps its address and its money, and each version of the mining root accepts a
  withdrawal from every earlier Boosts version. Its other calls work until a contract drops their form (U4). A Boosts
  whose code is no longer on the list of B §5 earns nothing more and loses its unclaimed epochs; the seller's SHELL does
  not depend on it. The owner can move either contract straight to the current version at any time. A new Wallet starts
  with a version whose `init` accepts the Boosts package of K1, and its owner moves it like any other.
- **U4.** Lets two releases work side by side, and stops a program before it pays for something that it cannot use. A
  release works with every earlier release that is not retired: its contracts, modules, miners and programs accept the
  calls, connections, events and stored data of those releases, and send them only what they accept. A release that drops
  a form is added only after each release that needs this form is retired; when the form is unsafe, that retirement may
  take effect at once (K3). A contract refuses a form that it does not know with `malformed` and commits nothing, and the
  attached value returns (G6, G12). Each program holds the id of the miner release with which it was published. From the
  `retire_at` of that release on, which it reads from `tee.release.retiring` in the background, it sends no `order`,
  `next`, machine order or Sandbox deploy, except the deploy of an order that it has already funded, and tells its user to update; it still closes, withdraws and reclaims. So a
  buyer's program needs no check of a single miner or contract: before that time each admitted one serves it, and from
  then on it pays nobody.
- **U5.** Keeps every machine order servable. After the new module is active, the order contract admits only miner
  releases that the module image carries. The update itself removes the others: the module operator sends `retire` with
  the current chain time to its order contract (R6). This is not the retirement of K3, so the verifier contracts still
  admit and renew the machines of those releases. An order of a removed release is refused with `not_admitted`, and its
  value returns (R2). An order paid before the removal gets the current miner release of the module image (R2, T §22).
- **U6.** Proves each update before step 1. GOSH runs the whole update on a private network, from the contract code and
  the program sources of the running release to those of the new one. The network holds open obligations of every kind:
  offers, deals with unpaid requests, a failed deploy, paid machine orders, a paid and a delivered lease, a proposal with
  votes, locked and unclaimed NACKL, and a Wallet and a Boosts that never move. The run checks the condition of each
  step, takes each step back and makes it again, and then lets the programs of both releases use the miners of both. GOSH
  publishes only the contract code and the sources of a run in which all of this passed.

## 6. Constants

| Constant | Value |
|---|---|
| Market commission | `ceil(row pay × commission_bp / 10,000)` of each paid answer's amount, 50 hundredths of a percent (0.5 %) of the paid tokens; the starting `market.commission_bp` (N2), copied into each deal's terms (S1); paid to the book with `closed` (G8, S3) |
| Handover backing | Exact seller allocation for one deal under G6/G8/B5, preserved in S1; returned net of the approved fixed outgoing funding on handover, or original buyer priority then seller on no handover. |
| Native network costs | G6/G8; only actual selected AVM execution/storage requirements, no independent reserves; distinct from documented fixed tariffs under G6. |
| Final-close availability | The earlier five-day duration is a conditional business availability target, funded by the minimum balance of G8. |
| Small mining epoch (S10) | 300 s |
| Account initialization | K2/P7/G6 apply actual native Init and storage/execution requirements. Retain the fixed START_BOOK attachment for the selected profile. There is no additional START_SHARED contingency. |
| Hosting providers and their prices (R1) | not set yet; each module operator sets the `hosting` of its order contract with `set_hosting` |
| Shared funding (B10) | Fixed `BOOK_KEEP` and `TOP_UP` from the valid N2 market snapshot, both zero at Init. The GOSH multisig publishes the selected profile values under N3. The B10 transfer uses the approved fixed G6 outgoing funding and precedes B9. |
| Offer lifetime | 20,000 s from `signed_at`, renewed by the seller; the starting `market.offer_lifetime_s` of the parameters contract (N2), applied by the books (B2, B13) |
| Silence of the seller | more than 1,200 s after his last message to the stream contract anyone may end the deal (S5); a constant of the contract |
| Invoice period | 60 s from the first waiting answer or refusal per deal, the starting `market.invoice_s` (N2, P12) |
| `RANK_WINDOW` (C1), offer history and rank window | the last 1,800 s (30 minutes) of offer history (C1); the starting state of the parameters contract (N2), tuned after live runs (§7) |
| `PAUSE_THRESHOLD` (C1) | an offer is paused when, over the window, it has at least 10 requests and its failure share is at least twice the median failure share of the model's other offers and at least 5 percentage points above it; the starting state of the parameters contract (N2), tuned after live runs (§7) |
| `RECOVERY_SHARE` (C1) | 5 % of new sessions, one share for all the paused and slow offers together (C1); the starting state of the parameters contract (N2), tuned after live runs (§7) |
| `TYPICAL_REQUEST` (C1) | 88,000 input tokens, of which 80,000 are read from the cache, 5,000 written short, 1,000 written long and 2,000 of none of these kinds, and 1,000 output tokens, by whose cost the buyer client compares offers unless the buyer states another request; a constant of the buyer client, not a value of the parameters contract |
| Provider endpoints and models | No network whitelist; actual canonical endpoint grants, discovery, qualification, signed offers and buyer filters (T §4, G10/P8/C1). |
| Session key | `session_id`; without it, the SHA-256 of the first system or developer message and the first non-system message |
| One-time number lifetime | 600 s; the starting `challenge_s` of each verifier contract (V11) |
| Registration lifetime | 86,400 s or less under actual V6 authenticated collateral expiry and applicable release retirement; the starting `registration_s` of each verifier contract, which puts the expiry into `verified` (V6, V11) |
| Registration renewal (P5) | halfway between `issued_at` and `expires_at` |
| Buyer endpoint port | the port of `config.address` (P2) |

## 7. Open values

Tuned after live runs (the starting values are in §6, chosen close to how routers pick providers; each is changed
only by measurements of live runs, and only by the GOSH multisig with `set_tuning` in the parameters contract, N3; the
values the contracts apply change the same way with `set_market`, N3, and `set_times`, V11):

- `PAUSE_THRESHOLD`: how much worse than those of the model's other offers an offer's failures over the last
  `RANK_WINDOW` must be before the offer is paused (C1).
- `RECOVERY_SHARE`: the share of new sessions that all the paused and slow offers together still get, so their
  recovery can be seen
  (C1).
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
- The largest `deploy_answer` body (including 16 deletion failures), the `sell`, `withdraw`, `order` and `reclaim` bodies with maximum endpoint/digest encodings of G12 and the longest price list in use, the deploy body of every system contract, including the stream contract, and the largest TDX and SNP `verify` body,
  wrapped in the wallet's `send`, against the network `max_body_size` (65,536 bytes on
  the stand, network value TBD).
