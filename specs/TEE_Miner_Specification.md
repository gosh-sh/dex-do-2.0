# TEE miner

**Current qualification scope (owner decisions, 2026-12-07 to 2026-12-11).** The classical SNP/Nitro base release and its selected actual providers are the current target. TDX qualification, common PQ migration and developer §9 extensions are deferred; retain their designs, not current acceptance claims. Provider research is not an admission list. Actual evidence, production policy, launch authority and released native interface qualification remain required. Fixed tariffs under M G6 are permitted once for real operations; they do not justify a separate reserve or ledger.

**Native authority, finality and funding (owner decision 2026-12-09).** Apply M §5's Native chain authority and Native reserves and finality rules to this document. The application consumes authenticated finalized native facts and the AVM-prescribed deterministic execution snapshot, not an independently reconstructed payment, replay or finality protocol. Only native-required execution/storage funding, explicitly required business amounts, and approved fixed M G6 tariffs for their real operations remain; count each once. A non-final native result is awaited through the existing native interface; it never becomes a failure by timeout or silence. No ordinary-transfer receipt ledger, arbitrary contingency amount, or duplicate native guarantee is an application requirement.

*First-release design, revised 6 November 2026. Interfaces and formats are defined in the [technical specification](TEE_Miner_Technical_Specification.md).*

## 1. What it is

The [TEE miner](../crates/tee-miner) is a program in a protected virtual machine on Intel TDX or AMD SEV-SNP. The TEE protects the machine's memory from being read or changed by the host. The hardware attestation report lets a verifier check the running image and its link to the miner's keys. Trust rests on this check and on the platform admission rules; the risk of physical access to the server is covered by §6.

A seller uses the miner to sell inference, that is, the execution of requests to the models of cloud providers, on the spot market. The buyer pays in SHELL. For paid services the seller also earns a reward in NACKL (§10).

The cloud provider hosts the protected VM, and the inference provider executes the requests to the models. These are different roles; one company may play both.

Who does what:
- **The owner, who is also the seller,** starts the approved image at a cloud provider, checks the attestation report and signs the binding of the instance to the owner's key and contract. The owner then passes only their own independently obtained API keys for any compatible public HTTPS inference endpoint chosen by the owner, the seller's wallet key and `config` with the seller's prices for each configured (exact API model ID, canonical endpoint). The secrets are encrypted for the verified instance.
The market requires native SHELL and signed inputs only. GUI, CLI, user accounts, subscriptions, SHELL acquisition and provider account/balance management are outside the protocol. No managed mining.
- **The miner** keeps its state in memory and only its keys and its owner's data, sealed to its chip and measurement, on its VM's disk; everything else it rebuilds from the chain (technical specification §6.1). On a request from the seller program it calls the provider over a protected connection and returns the answer to the seller program. With a request certificate it confirms the model, the number of tokens according to the provider's report and the measured execution time. The certificate of a successful answer serves as an invoice. At the owner's request the miner also signs the provider's statement of spending.
- **The seller program** is part of the same image and works with the market: it registers the miner, posts the offer, accepts buyers' requests, passes the answers to them and sends the certificates to the stream contract.
- **Network contracts.** The verifier contracts (SNP, TDX, Nitro) check a miner's TEE attestation report, one per platform; only registration and renewal pass through them, deals never do. The seller's standard wallet holds its miner's registration and sends offers and invoices only while it is valid. The spot order book ("the book") lists the sellers' offers of one model. The stream contract is one deal: one session of a buyer with one seller. It holds the money of the session's requests and pays the invoice of each request in SHELL. The seller wallet's Boosts contract records the paid work. The parameters contract holds the values tuned during operation: numeric market economics and buyer tuning; no provider/model/Book whitelist; only the GOSH multisig changes it. Their rules are in the [market canon](TEE_Market.md).

The miner does not execute market rules: the seller program passes it a request and a `context`, a 32-byte identifier whose meaning is defined by the market. Providers use one measured OpenAI-compatible adapter for standard APIs, and genuinely distinct protocol adapters only when needed. The owner grants the exact HTTPS endpoint and its own credential; models are discovered and qualified by the measured adapter, not admitted by Parameters. A GPU and a model of its own are not needed in the first release. A provider with a model inside a GPU TEE can be connected by a plugin that verifies its attestation.

Platforms: Intel TDX and AMD SEV-SNP. A cloud is suitable only if a genuine hardware report is obtained from inside the virtual machine itself.

Release contents: the image (miner, plugins, seller program), the deployment module (§6), the verifier contracts (SNP, TDX, Nitro), the standard wallet and the market contracts and programs of §13. The miner does not recount tokens in place of the provider, does not sign arbitrary data and uses ready-made TDX and SNP verification libraries. The scheme needs no ZK proofs or external trusted verifier; an IP address does not serve as proof of placement.

## 2. Who knows what

| Who | What it does | What it does not know |
|---|---|---|
| Miner | Keys, attestation, calls to providers, certificates, spend statement | The rules of deals, wallets and market contracts |
| Seller program | Buyers, offers, stream contracts, passing answers | The providers' working keys |
| Network contracts | Attestation checks, the registration in the seller wallet, the book, payments and rewards | Secrets and the content of requests and answers |

The seller program is part of the image and is measured together with the miner; it talks to the miner inside the machine. The owner talks to the miner from outside over the network; everything secret is encrypted to the miner's key and signed with the owner's key.

## 3. What the miner can do

Commands, formats and limits are in the technical specification. In substance:

- At each start the miner creates its signing, secret-decryption and HTTPS keys inside the TEE. The public identity and the hash of the HTTPS public key are included in the key manifest. The hardware report binds that manifest to the measured miner. Private keys remain inside the process.
- The user obtains and supplies their own provider-issued working API key together with the exact canonical base URL chosen by the user, signed/encrypted to the verified TEE; the signed target and URL must match, and actual TLS is verified. Standard adapter uses that key directly. No mandatory provider-management credential, account creation, automatic API key issuance or inference balance management by the market.
- The miner executes a request at the provider and passes the answer to the seller program. After completion a signed receipt is available: a detailed record of how the request was processed, with the provider's data and the certificate.
- The request certificate is a compact signed record: `context`, model, number of tokens, time to first token, processing duration and outcome. Verifying the signature takes one operation; the contract checks the right to payment separately. The certificate of a successful answer is an invoice; a probe, a busy answer and failures give no payment but allow the results of requests to be counted (§8.1).
- Spend statement: at the owner's request the miner signs the provider's answer about charges to the working key (§9).
- The miner cannot sign arbitrary data. It writes to disk only its sealed state (technical specification §6.1).

## 4. The image

The image is built from pinned versions of the miner, the shared protocol adapters and the seller program; providers and models are runtime owner grants and actual authenticated API discovery. An independent rebuild must give the same bytes and hash; this is checked at release. The verifier contract matches the hardware measurement against the expected measurements of the approved release. The hash of the image file and the hardware measurement are different values; the release rules link them to each other.

The form of the image depends on how the cloud provider runs an application in a protected VM:
- **Containers for dstack.** If the provider has the [dstack](https://github.com/Dstack-TEE/dstack) platform, it boots the protected VM, runs the miner and seller program containers in it and provides hardware attestation through its agent. We pass an application description with pinned container hashes; the hash of this description serves as the release identifier. The build of the miner container is in [deploy](../deploy).
- **Boot UKI for an SNP machine without dstack.** If the provider accepts a ready image for the measured boot of an AMD SEV-SNP VM, we pass one file with the Linux kernel, the initial file system, the miner, the seller program and the shared adapter. The built-in init brings up the network and starts the processes; the miner obtains the hardware report through the SNP driver. The release identifier is the hash of the UKI, and the hardware measurement also covers the firmware and the launch parameters. The code of the [UKI build](../deploy/uki) and of the [init](../crates/tee-miner-init) is in the miner repository.

Both forms run the same miner and plugin code. They differ in packaging, process start-up and how the platform report is obtained. The terms of deals and the miner API do not depend on the image form.

For one release all owners use the same UKI bytes. The owner's keys, the address of the owner's contract and the secrets are passed after start and do not change the image. The code and the rules of operation are pinned in the image; provider addresses may change only through a new authenticated owner credential grant for the exact changed endpoint; no owner-specified proxy or trusted certificates. Test providers, debugging and files with secret keys are not part of the release.

The same rule applies to HTTPS: the miner generates its key and requests its certificate after boot. Neither a per-machine key nor a certificate or IP address is embedded in the UKI. A public IP supplied by the runtime network configuration is only an input to certificate issuance; it cannot change the approved code, trust roots or expected address obtained by the deployment module from the provider.

For a UKI the provider must publish the measuring firmware and a way to build it reproducibly: the expected measurement is computed in advance from the firmware, the file and the launch parameters. [18, 19, 20] For dstack the platform version and the attestation parameters of the chosen TDX or SNP configuration are pinned. [9] The exact content of both image forms is in technical specification §3.

## 5. On-chain verification

The verifier contract receives the hardware report, the key manifest and the certificates needed to check the platform signature. Anyone may prepare the certificates in advance; the report goes through the seller wallet (`TEE_Market.md` V4, V5, W3). The contract takes the admission rules, the network time and the nonce for the check from its own trusted state. The contract does not access the internet.

The contract checks the report signature along the Intel or AMD chain of trust, the admissibility of the versions of the protected platform, the absence of debugging, the expected measurement, and the link to the verifier's nonce and the manifest hash. For AMD the launch policy is also checked. Separate variants of the verifier contract are deployed for TDX and SNP; the variant of one platform rejects the report of the other.

The result is verified information about the miner: platform, hardware identifier, release, keys, the state of the trusted platform and the validity period of the check. Attestation is needed at registration and at renewal. Verified certificates and revocation information may be reused only within their validity periods and the current policy. Details are in technical specification §20.

The source code of the verification is in the [shared Rust core](../crates/tee-miner-verifier). AVM contracts use it through the [AVM library](../crates/tee-miner-verifier-avm); caller example: AVM (`tests/tee-verifier/runtime/avm-caller/src/lib.rs` in the source repository).

## 6. The deployment module: proof that the TEE is at a cloud provider

### 6.1 Why

The hardware report confirms the image, the keys and the permanent identifier of the processor chip. It does not say where the server is. The scheme accounts for the risk of physical attacks on the hardware ([1] §2), so registration needs a separate confirmation that the machine is in the provider's data center, to which the seller has no physical access. This confirmation is issued by the deployment module. The provider's own signature is not needed for it: the module works with any provider that has a console or an API for ordering a machine with our image. VPSBG, OVH and the other providers are equal in this. Providers are taken only from a whitelist: the module works only with the providers whose console plugins are explicitly added to its image, and only at the console addresses pinned in the image. If the provider is not on the list, a machine cannot be deployed there and no certificate can be issued.

### 6.2 What kind of program it is

The deployment module is a separate open-source program in a TEE, and it runs only in AWS. Its source code is stored on-chain: each version of the module is a snapshot of the code on-chain, an image built reproducibly from it, and the measurement of that image recorded by the GOSH multisig in the contract with the deployer and miner code. Anyone can build the image from the on-chain code and compare the measurement. The module registers its key through the Nitro verifier contract with its own attestation (`TEE_Market.md` 4.2, V8). Trust in the module is given by AWS and the open code. The module runs in AWS as a Nitro Enclave: a separate isolated machine without a disk, without a login and without a network of its own. AWS itself measures the enclave image and signs an attestation document that contains both this measurement and the fact that the enclave runs in AWS. So one document confirms two facts at once: that the module is in AWS and that exactly the published code is running in it. An ordinary AWS machine with SEV-SNP does not give this: there the hardware measurement covers only the AWS firmware, and the code from the image is not included in it. The chain verifies the AWS document at module registration; the AWS signature needs a separate verifier contract (technical specification §22). Therefore, to trust a deployment certificate one does not need to trust GOSH.

The module holds its module operator's accounts at the providers and calls their consoles or APIs only over TLS at the addresses pinned in the image. For each provider the module has a plugin of its console: order a machine, upload an image, start it, learn the address. The first plugin is VPSBG.

### 6.3 Deployment and authenticated miner identity

A deployment starts on chain, so that an order and its answer never depend on a connection to the module: the seller's wallet places an order with the number of a hosting provider and an admitted miner release in the order contract `miner.order` of a module operator, paying that operator's price, and the operator's deployment module reads that order from a Block Manager of the network, as the seller program reads the chain's events (`TEE_Market.md` 4.10); it takes orders from no other order contract. The deployment module orders the machine through the provider's authenticated API using its module operator's account, uploads the canonical miner image and starts it. The machine ID and expected public IP come from that API. The seller supplies neither the address nor a certificate or a trusted key.

The miner creates its HTTPS private key inside the TEE and obtains a certificate for its public IP from a trusted certificate authority. The module connects to that exact IP, validates the certificate, and obtains a fresh hardware report over the same HTTPS connection. It checks the admitted image and verifies that the public key used by that connection matches the key bound into the report. Both checks are mandatory: accepting a key merely because it appears in a genuine TEE report would also accept a different genuine miner reached through a redirected connection.

The module returns its checked result on chain so the seller receives it without a direct module connection. Only after the checks above does the module sign its deployment certificate and send it through its own wallet to the Nitro verifier contract, which checks the module's registration and passes it to the seller wallet that placed the order; a failed attempt is reported the same way with its error code, step and console IDs, and the module tries again on what that attempt left subject to D3/D4 reconciliation (technical section 22.6); if an original remains unknown, the paid order remains pending, possibly indefinitely. The seller wallet keeps the certificate's hardware identity for the miner's registration: this verified chip is associated with this provider machine, at this time, by this admitted module version. If the admitted image check fails, the module stops the newly created machine through the provider console and confirms that it stopped. If the machine's host is one the policy does not admit (a processor product or CPU stepping without a policy row, or firmware or platform state that the policy refuses), the module stops and deletes that machine and orders a new one within the same attempt; after a set number of such machines the attempt fails like any other (technical section 22.2). It issues no certificate. A failed or unconfirmed shutdown is reported as an error.

The module deletes unused machines and old images left by failed attempts so they do not remain at the module operator's cost. After a failed attempt's answer and before the next attempt, it deletes the machine if the attempt ended with `measurement_mismatch`, its mismatch shutdown failed, the console refused it or it will not be reused, and the old images, including those on a reused machine. Up to 16 failed or unconfirmed deletions of the order, oldest first, are reported in the next attempt's signed answer; all remain due for retry at `DEPLOY_RETRY` intervals until confirmed, even if deployment succeeds. After a restart of a successful order the module finds every resource with the order's label and deletes every machine and image except the delivered `machine_id` and `image_id`, which the signed success answer names; this also recovers deletions omitted from its bounded list. Only after D3 resolves possible old submissions does startup recovery of an open order with no labelled resource establishing an unanswered attempt yield `restarted` at step `request` with empty IDs; no persistent local attempt record is kept. This deletion is separate from the exact-machine mismatch shutdown: it never replaces shutdown confirmation or changes its failure answer. The console plugin provides `delete_machine` and `delete_image` for exact resources with confirmation (technical sections 22.2 and 22.6).

The provider is trusted to report its machine and address assignment correctly and to maintain that assignment; the certificate authority is trusted to authorize the IP correctly. The network path and the AWS parent proxy may redirect traffic, but cannot authenticate a substitute unless they can present an accepted certificate and its private key for the expected IP. This guarantee therefore assumes that the attacker has neither such a key nor control of the CA's IP-validation path. An IP certificate confirms control at validation time, not exclusive ownership by the currently ordered VM. A still-valid certificate retained by a previous IP holder is outside this guarantee and must be covered by the provider's address-assignment assumptions or a stronger admission policy. Short certificate lifetime alone does not remove that case.

These assumptions are part of the cloud-placement guarantee. Neither an IP certificate nor a hardware report independently proves physical location against a dishonest provider. A provider redirecting the address elsewhere is outside this guarantee; it is not treated as harmless.

The Nitro verifier contract checks the deployment module's registration and the signature of its answer and passes the certificate's hardware identity to the seller wallet, and the miner report's hardware identity must match it. The seller wallet keeps the proven hardware identity, so a miner restart and its new keys on the same machine need no new certificate until a critical change of the deployment module's platform (technical section 22). A hardware change requires a new check. HTTPS certificate renewal and deployment-certificate validity are separate lifecycles.

The cloud account belongs to the module operator. Whoever controls it could redirect a machine's address to other hardware, so GOSH admits each module operator once, by deploying its order contract (`TEE_Market.md` K1); no call withdraws one admitted module operator. The seller receives the running miner, binds it to the seller's contract and supplies inference credentials. A seller that is not itself that module operator does not receive cloud-account access that could replace the image or reassign its address. The module does not follow a machine after it delivered it: its work ends at the start of the machine, and the rest is the machine owner's. The seller orders its machine on chain (`TEE_Market.md` R2); the machine itself is paid for by the module operator's account at the provider. The module accepts deployment orders only from its module operator's order contract; its bound module operator only binds and registers it, gives it the account credentials and calls `recheck` for a machine that needs a new certificate (technical section 22); a recheck sends its new certificate on chain like a deployment answer, to the seller wallet whose order delivered the machine (technical sections 22, 22.5 and 22.6). Exact certificate, attestation, renewal and shutdown rules are in technical sections 5, 8.1 and 22.

### 6.4 Versions and new clouds

The hosting provider whitelist is the set of console plugins in a module version; it is unrelated to inference endpoints, which have no network whitelist. A new provider is a new console plugin, that is, a new module version: a new code snapshot on-chain, a new image, a new measurement, a new entry in the contract with the deployer and miner code and a new module registration. This is a hosting-console rule, not inference provider admission (T §4). The module version is recorded in every deployment certificate. The admitted versions are the entries in the contract with the deployer and miner code; certificates issued by an earlier version stay valid, and no version or certificate can be revoked. The Nitro verifier contract accepts an answer, with its certificate, only of a registered module (`TEE_Market.md` V12); a seller wallet keeps the certificate's hardware identity until a critical `nitro` change, after which `POST /v1/recheck` at a running module gives a new one (technical specification §22). Several instances of one version may run at the same time; their certificates are equivalent.

Security-policy changes apply to a whole hosting provider or platform profile, never to an individual machine or registration. The GOSH multisig decides on each vulnerability and publishes the changed on-chain policy with its effective time, chosen from the severity and whether a fix is available now, so users can relocate before it; nothing is triggered automatically; existing registrations keep their issued expiry. Noncritical advisories never require a stop. Who watches a change, and what a critical change does to the keys, is in technical section 20.2. GOSH publishes the software; a future community publisher is possible, with no mechanism specified here.

### 6.5 What the module does not do

The module does not keep the seller's secrets and does not see requests: it only orders the machine, takes the report and signs the certificate. It does not replace the miner's registration: the miner registers itself, and the deployment certificate is one of the conditions of registration. The certificate fields, the module interface, the console plugin and the verification rules are in technical specification §22.


### 6.6 Clouds that sign reports with VLEK

AMD can issue a cloud provider its own endorsement key, VLEK. A report signed with it chains to AMD (ARK → ASVK → VLEK), and the VLEK certificate names that provider in its `CSP_ID` extension. Only processors into which the provider loaded its VLEK can sign such a report, so a seller's own server cannot produce one with that `CSP_ID`.

For such a provider the report itself proves that the processor is in that provider's cloud. An entry in the contract with the deployer and miner code admits the provider by its `CSP_ID`; no deployment module and no `DeployCert` are needed, and anyone, including the seller, may rent the machine from any account. The account holder can still stop the machine or replace its image, but cannot move the miner onto hardware outside that cloud: a replaced image fails the measurement check, and a report from any other hardware carries no admitted `CSP_ID`. Redirecting the machine's address to other hardware, which section 6.3 limits to the admitted module operators, therefore gains nothing.

Conditions:

- The launch measurement must cover the admitted miner image. A provider whose SNP measurement covers only its own firmware does not qualify, for example an ordinary EC2 instance (technical section 22).
- The provider remains trusted, as in section 6.3, to keep its servers out of customers' physical reach and to load its VLEK only into its own servers.
- TDX has no such provider key: Intel's PCK certificate identifies the platform, not the cloud. TDX machines, and SNP providers whose reports are signed with VCEK, including VPSBG today, keep the deployment module and the cloud account of an admitted module operator of section 6.3.

The seller wallet rule is in technical section 20.3 and `TEE_Market.md` W3.

## 7. Keys and registration

1. The keys of the miner and of the seller program are created at the first start inside the TEE. They live in memory and, encrypted with a key that only this chip gives to this exact measurement, on the VM's disk, so a restart with the same measurement keeps them (technical specification §6.1). An upgrade hands them to the new release's instance after both instances verify each other's attestation (§6.2). Another machine, a lost disk or a TDX CVM, which has no sealing, gives new keys.
2. The owner keeps their wallet key and passes a copy of it to the seller program through the miner, encrypted for the verified instance. This key controls the seller's wallet contract and signs the seller program's calls to the market, including the delivery of invoices to the stream contract. Because the key is also known to the owner outside the TEE, its signature alone does not prove that a request was executed in the TEE: the miner's certificate is needed for that.
3. A restart with the sealed state keeps the registration; a start with new keys is a new registration that replaces the old one in the seller wallet.
4. For registration the verifier contract of the platform issues a one-time number. The seller program obtains a report with it and submits the report, the key manifest, the signed owner binding and the confirmations of §6 through the seller wallet (`TEE_Market.md` 4.2). The seller wallet named in the binding checks that the binding names it and that it sent `verify` itself; a double signature alone does not prove this authority. The wallet pays the fees. The record fields are in `TEE_Market.md` W3.
5. Creating and funding the seller's wallet stay outside the TEE; the seller program receives the seller's wallet key from the miner.

Each seller's standard wallet holds its miner's registration (`TEE_Market.md` W3); there is no shared registry. A new image or new key requires registration under W3; selecting compatible provider endpoints/discovered models or changing seller/config prices/deals alone does not; a new rule is a new entry in the contract with the deployer and miner code; a verifier fix or security-policy change is published as a new code selection in the same owner-controlled package and applied by `CODE_UPGRADE` to each affected contract, preserving its K1 address (`TEE_Market.md` K4).

## 8. Request and certificate

The buyer's order in the spot order book is its consent to the model and the deal's terms. The seller program in the TEE admits each request at once from its own state of the deal, which it follows on chain in the background: that the deal is open and this seller is its seller, that the request's number is unused, that the deal's money ahead covers the request's reserve and, when the request sets `max_tokens`, that the request stays within it (§8.1). No request waits for the chain, except for the seller program's reads of a deal it does not know yet (P10). The seller program then passes the request to the miner with the request's `context` and the model name. The provider address is the owner's authenticated endpoint grant (T §4/9.4); the measured adapter and rules for checking its TLS connection are pinned in the image. One miner serves requests for different models and providers at the same time.

The certificate of a successful answer confirms that the miner executed the request over a protected connection, received a completed answer of the permitted model and reported the input, cached and output tokens from the provider's report. The invoice is issued even when the buyer disconnected before the end of the answer. Tokens of another model do not count towards the invoice. The provider's counters may include input, cached and user-hidden tokens; this is not the number of visible words. The provider is responsible for the declared model; a plugin for models in a TEE may additionally verify its attestation. The contract does not repeat the inference: it checks the miner's attestation, the certificate signature and the payment conditions.

### 8.1 Stream handling in the TEE, seller choice, price and deal

A request is one inference call at one seller. A deal is the stream contract that the book creates for a session of a buyer with one seller; it serves the session's requests, numbered 1, 2, 3, …. Stream processing and error control are performed in the seller's TEE; the protocols of specific providers stay in the miner plugins. The miner's part is listed first. The market's part follows as a summary: its rules and constants are in the [market canon](TEE_Market.md).

**The seller's TEE** (technical specification §10.6, §10.9)
1. After credential activation and model discovery, qualify owner-selected admitted pairs under the applied seller/config and live P8 claim, with the bounded streaming probe groups of T §10.9 at activation, relevant changes, recovery and renewal. It checks the availability of the model and the presence of a final token report (`usage`), and measures the time to first token (TTFT) and the answer speed. The probe certificate is not paid; the seller pays the provider for its tokens. Offer only within still-valid demonstrated capacity; withdraw invalidated capacity, not a still-valid lower qualification merely because a higher trial is pending or failed (T §10.9, M P8). The probe does not reserve future quota, balance or performance. A single probe is not capacity qualification. Test both the actual upstream shared quota and the complete miner + seller capacity of the real CVM (CPU, memory, network/connection and pending-state bounds) under T §§10.6,10.9,18.8. The 256/vCPU ceiling is not a guaranteed sale capacity. All pairs and tools share the smaller independently qualified local bound, with separate provider limits; retain only supported reservations under M P8. Bounded non-billable concurrent probes can test a higher upstream limit while ordinary admissions remain at the old one. Revalidate before renewal and on relevant failures.
2. Every accepted request receives a certificate with an outcome: successful answer, successful answer with a broken command, probe, busy, error before the first token or after it. Only a successful answer is paid; confirmed errors and busyness are counted separately from probes.
3. Before the first token: a provider error or no token for longer than T is a refusal certificate, with no invoice.
4. After the first token: a provider error or a pause longer than T ends the stream with an error and a refusal certificate, with no invoice. There is no switching. The miner defines the error format: a final chunk with an error flag, our reason code and the provider's original error code and text is sent into the stream. The provider plugin only tells the miner when the next chunk of the answer arrived and when the provider reported an error (technical specification §11.2).
5. Buyer disconnect: the miner reads the answer to the end within the timeouts. If a result suitable for certification is received, the invoice includes the whole token consumption reported by the provider, including after the disconnect. If there is no such result, there is no invoice.
6. Admission follows T §10.6 step 2: if terminal retention cannot be reserved, return receipt-free `503 not_ready` before admission; only with terminal retention reserved does execution-slot exhaustion return immediate certified `429 busy`. Until the first token, connection keep-alive messages (`keep-alive`) are sent; they do not count as tokens. The intervals are measured with the guest kernel's monotonic clock; no TSC or SecureTSC is required. The seller program keeps the guest clock on the chain's time (`TEE_Market.md` P13).
7. Instead of text the model may return a command for the buyer's application: a function name and its parameters. The plugin checks that the command parameters can be parsed. A broken command is a separate certificate outcome, status 6: the answer is paid as a successful one.

**The market** (`TEE_Market.md`; the rule ids are in brackets)
- **Offer.** For any selected usable (exact API model ID, canonical HTTPS endpoint) the seller reserves actual capacity under P8 and the miner signs the three prices in SHELL per million tokens, the exact readable endpoint, offered context length, slot increment/backing and expiry under G10. The Book stores that URL, and buyers independently filter its verified opening by exact URL or parsed DNS origin, model, price, capacity and rank. No multisig provider, model or Book listing. The endpoint's TLS verification is a measured miner statement, not a proof of model weights, provider billing or a TEE upstream. A protected offer additionally needs X6 evidence. The seller's own private access address remains encrypted to the buyer in P16/C2 and is not the public provider endpoint. Owner prices and requested sale slots come from seller/config, actual capacity from measured qualification. Cache writes count as input under G3; native offer lifetime/renewal and settlement stay unchanged.
- **Session.** The buyer client maps each API call to a session as a router does: by the application's `session_id`, or else by the hash of the first system or developer message and the first non-system message (C7). One session is one deal with one seller, so the provider's cache stays warm.
- **No waits.** No request waits for a message to the chain or for its processing, except the first request of a session and a move: the buyer client then chooses a seller (C1) and orders a deal at once, and the seller program hands over its endpoint, encrypted to the buyer and signed in the TEE; the order and the handover take two blocks (C2, P16). The buyer client numbers the requests of a deal itself and sends each one to the seller at once (C8); the seller program admits it from its own state (P10). The buyer client keeps each deal's one-time private keys, its session and its next request number on its own disk, so a restart resumes its sessions (C9). The buyer client always asks the seller for a stream and returns one JSON answer to an application that did not ask for streaming (C0).
- **Order and money ahead.** The order sends the deal's first money to the model's book, which creates the stream contract with it. A deal holds money for several requests: in the background, before the deal's free money runs out, the buyer client tops it up through the book. The commission, 0.5 % at the start and set by the GOSH multisig in the market values, is paid only on paid tokens, with each invoice; money not spent returns to the buyer in full. Each admitted request counts its worst-case cost at that seller's prices, its reserve, against the deal's free money; a request the money does not cover is refused without a certificate and is not a failure (G3, G8, B4, B5, B11, P10, C2, C10).
- **Handover backing.** The offer funds signed, frozen per-slot allotments. Each accepted order consumes one, independently of lower later fees. Actual native costs/returns and original buyer/seller obligations follow G6/G8/S5/S9, including conditional funded no-handover principal protection; no unconditional refund after unfunded rent or unknown costs.
- **Payment.** The seller program sends the certificate of a successful answer to the stream contract as the invoice. The stream contract pays it at the seller's three prices, at most the deal's worst-case reserve, and keeps the rest for the next requests; the book publishes the result of the request at once, and the stream contract reports the paid work through the seller wallet to its Boosts contract (S2, S3, B6, S10, §10). Each request pays at most one invoice, so a repeated certificate never repeats a payment or a record.
- **Refusal.** The seller's TEE gives the certificate of a refusal or of a busy answer to the buyer together with the error. The seller program or the buyer client sends it to the stream contract; the request is finished at once and nothing is paid for it (P12, C5, S4). Before the first token, `429` or a failure moves the session (C4); every other error goes to the application unchanged, and the deal stays open.
- **Seller choice.** By default the buyer client first considers eligible zero-price candidates (highest rank, random ties); otherwise computes the common-context G3 reserve using the smallest eligible context length for comparison and draws one candidate with weight 1/price², takes its price and then selects the seller with the highest rank at that price; the rank is the seller's uptime over the last 30 minutes (`RANK_WINDOW` in the parameters contract), from the results the book publishes. A seller whose failures are far worse than the others' gets no new sessions until it recovers, except a small share (C1).
- **Move.** Before the first token, on `429` or a failure (a 5xx error, a setup error, no connection or a silent seller, no first token within T of the connection or, on a kept connection, of the request), the buyer client at once orders a deal at another seller, sends the same request there and closes the old deal in the background. A move counts as a buyer disconnection (item 5 above): an attempt with a certified result is paid; a refusal, a silent seller or a certificate after the closing time is not. After the first token there is never a move (G7, C4).
- **Close.** The first close stops a deal: the seller program admits no new request once it sees it, and the stream contract still accepts invoices and refusals for 20 minutes, so a certified answer is still paid. A second close after that time settles the remaining original buyer/seller entitlements under M S5/S9, net of actual costs and including late reserve returns. The buyer may close a deal at any time, and anyone may close it after 60 minutes without a top-up, invoice or refusal (G5, S5, C6).

T is a market constant. The miner counts it from sending the request to the provider; the buyer client waits T from its own connection or, on a kept connection, from its request (`TEE_Market.md` C4).

**Diagram 1. Start, owner binding, provider access, probe, registration**

```mermaid
sequenceDiagram
    autonumber
    participant U as Deployment module (TEE in AWS)
    participant V as Provider console
    participant O as Owner
    participant M as Miner (TEE)
    participant P as Inference provider
    participant T as Seller program
    participant W as Seller wallet
    participant R as Order contract (miner.order)
    participant N as Nitro verifier contract
    participant D as Module wallet

    O->>W: send the paid order
    W->>R: order {provider, release_id} with money
    Note over R,U: module reads deploy.order from the Block Manager
    U->>V: order a machine from the module operator's account, upload the miner image, start
    V-->>U: machine identifier, address
    Note over M: start of the approved UKI: keys sign, kem, bootstrap_nonce C
    U->>M: POST /v1/attest {nonce U}
    M-->>U: evidence: image measurement, chip identifier
    U->>D: send the signed deployment answer
    D->>N: deploy_answer {answer, answer_sig}
    Note over N: checks the module's registration and signature; emits deploy.result
    N->>W: deploy.order.success with DeployCert and machine address
    Note over W,O: seller reads deploy.result from the Block Manager
    O->>M: GET /v1/status
    M-->>O: key_manifest (operator = null), C
    O->>M: POST /v1/attest {nonce R}
    M-->>O: evidence: the report is bound to R and the manifest (technical spec. §7.1)
    Note over O: attestation check: measurement, policy, sign key
    O->>M: PUT /v1/operator {network, owner_contract, owner_pubkey, miner_pubkey, nonce: C, owner_sig}
    M-->>O: owner_binding {binding_hash, owner_sig, miner_sig}
    O->>M: POST /v1/secrets provider_credential (HPKE to kem, owner signature, secret seq)
    M->>P: activate user-issued key at exact approved URL, discover models
    P-->>M: actual discovery response
    O->>M: POST /v1/secrets tool_data: wallet (the seller's wallet key) and config (prices by model and canonical endpoint, address, collateral key)
    T->>M: apply config and claim selected admitted pairs' probe slots under P8
    loop bounded group for a selected admitted pair (T §10.9)
        M->>P: streaming probes, limit 200 output tokens per member
        P-->>M: answers, final usage, completion
        Note over M: status 2 per admitted member, actual group qualification
    end
    M-->>O: status: profiles.*.probe (group outcome)
    T->>M: PUT /v1/tool/keys/{purpose} (wallet_ed25519, tls_spki_sha256)
    Note over T: registers the miner and publishes offers within actual qualified capacity (TEE_Market.md 4.2 and 4.3)
```

**Market scenarios and constants.** The sequence diagrams of the market (a new release, miner registration, a listed book that takes offers, the first request of a session with its answer and payment, a refusal, a switch to another seller, a deal that closes, the next request of the same session) are in `TEE_Market.md`, section 4, and its constants in section 6. They change only with the market rules and are not miner settings. Diagram 1 above shows only the miner's start.

## 9. Spend statement at the provider

At the owner's request, where the qualified adapter supports authenticated spend reporting, the miner returns the actual provider statement with its true key/account scope. It is informational only, not payment/mining authority or proof of exclusive usage of the user's own key. When unavailable return unsupported, not an estimated cost.

## 10. NACKL mining

Paid inference earns SHELL and native NACKL work via S10/W7, the wallet's Boosts contract, mining_root and authorized system minter under TEE_Boosts_NACKL.md. Availability Boosts: one per completed qualifying idle second per registered trading wallet/CVM, not per model or provider; use actual P8 reserved capacity and B §2 verified interval, no stale counter accrual. Each independent wallet has its own Mamaboard and locked NACKL; old PopitGame remains separate. No per-user identity registry. A user can operate multiple independently funded wallets/CVMs, subject to actual qualified resources.

The book admits an offer only from a standard seller wallet with a valid registration and only with the miner's signature of the offer (§12); the buyer client checks the registration in the seller wallet, the connection fingerprint, and the offer's signed endpoint and context length (C1, C2).

## 11. Provider plugins

Users choose any compatible public HTTPS inference endpoint and supply their own working API key. Standard OpenAI-compatible endpoints share one measured adapter, actual TLS discovery and normalized usage checks (T §§4,11). No provider/model whitelist, approval transaction or new image for ordinary compatible additions. Buyer independently chooses which endpoint to trust. Only a genuinely different protocol or required upstream TEE evidence may need a distinct measured adapter. OpenRouter is optional. No market-managed provider accounts or keys.

## 12. Restart and admission period

After a restart with the same measurement the miner restores its sealed keys and owner's data (technical specification §6.1): its own keys, the owner binding, the provider credentials, the seller's wallet key and `config` and the acknowledged protected originals; the seller program reads its registration, offers and open deals from the chain and resumes each deal only within funds reconciled under M P10/P18. A missing RAM-only certificate or lost reply does not authorize reuse of unresolved exposure. Only when the sealed state cannot be opened (another release without a handoff, another machine, a lost disk, a TDX CVM) does the miner create new keys and register again; the owner then repeats the binding and sends the provider credentials, the seller's wallet key and `config` again; deals made with the old keys are not served, buyers switch, and each such deal settles its original buyer/seller funds under S5/S9 at final close. An unfinished request with definitively no certificate/submission receives no invoice; an unresolved previously emitted invoice retains its original financial exposure under M P10/P19. [3, 4]

In the first release a registration is valid for a day; the verifier contracts hold this lifetime and the GOSH multisig can change it (`TEE_Market.md` V11). The seller program renews it halfway through its term, after 12 hours of a day (`TEE_Market.md` P5), with the same check, so that the admission periods overlap. The actual term is read from the seller wallet: if authenticated collateral or applicable release retirement shortens it under V6, the renewal is earlier. For a running instance the same miner key is kept. New offers, requests and charges require a valid registration of the corresponding key. If the renewal is not done in time, no money is charged; expired registrations give no right to payment. Offers are withdrawn, and requests already started finish within their timeouts. Only paid certificates add tokens to the mining contract. All periods are determined by the network time; the seller program in the TEE and the contract check the current registration (technical specification §13).

## 13. Seller program, buyer client and market contracts

The spot order book, the stream contract, the Boosts contract, the mining root contract, the standard wallet, the seller program and the buyer client are specified in the [market canon](TEE_Market.md); the verifier contracts are the ones built in this repository. All of them are written in this repository in Rust, and the contracts are AVM Rust contracts.

What the miner's release requires of the seller program is in technical specification §21. In substance:
- The seller program calls the provider only through the miner; provider addresses and keys are not accepted in its settings.
- It receives the seller's wallet key from the miner, not from a file; the key of its secure connection is created inside the TEE at its first start, kept in its sealed state and enters the attested manifest.

## 14. Acceptance criteria

1. **TDX.** On a real Intel TDX machine the whole path passes: the owner's check of the report and the binding → a working key at the provider and the model probes → transfer of the seller's wallet key → registration in the seller wallet → offer → a deal through the spot order book → buyer requests → invoices → payment in SHELL → the report of the paid work through the seller wallet to its Boosts contract, which records it → withdrawal to an external wallet.
2. **SNP.** The same path on a genuine AMD SEV-SNP machine with a genuine report; plain SEV without SNP is not accepted. On the provider's machine: the measurement matches the one computed in advance, and an image with one changed byte gives a different measurement and a refusal.
3. **Verifier contract.** Both variants work in the Acki Nacki network; a report of another platform is rejected; time, memory and the maximum input size are measured. Not accepted: a wrong signature, a foreign root, a foreign measurement, outdated firmware, an expired period, a foreign nonce, a foreign network, a foreign key, enabled debugging.
4. **The miner is not bound to one seller program.** Any seller program works with the miner through the same interface, and interface tests check this without the code of a particular seller program; a new standard OpenAI-compatible endpoint and model are added by the owner's credential grant and actual discovery without changing/rebuilding the miner; genuinely different protocol adapters follow measured release; an independent library checks receipts and certificates offline.
5. **Statement.** Where actual authenticated spend is supported, report its true account/key scope. Compare growth with receipt costs only for a test interval of exclusive controlled usage; a user-issued key can also be used elsewhere. Unsupported spend returns unsupported, not an invented number. Verify the user-issued secret is never disclosed and is bound to the exact owner-granted endpoint.
6. **Image cleanliness.** Rejected: a test provider, a proxy from the environment, a planted key file, a secret with a wrong signature, a secret for another instance or a repeated one; a claim without a miner certificate gives no NACKL; tokens of another model do not count towards the invoice.
7. **Fault tolerance.** After a restart with the sealed state, the same keys and valid registration are restored; open deals resume only within reconciled funds under P10/P18, without repeated payment of earlier requests, and an upgrade hands the state to the new release (technical specification §6.1, §6.2). After a start with new keys, a new registration and a repeated transfer of the seller's wallet key happen without repeated payment of earlier requests. The renewal of the registration with overlapping periods is checked. An expired registration blocks new sales and debits; started requests finish (§12).
8. **Registration.** An offer without an active registration is refused; the buyer checks the registration, the connection fingerprint, and the offer's signed endpoint and context length (C1, C2).
9. **Seller in the TEE (§8.1).** Actual provider/model discovery and recent concurrent qualification under T §4/10.9/M P8 are required; each admitted probe member gets status 2, the group determines qualification; a failed higher trial does not invalidate still-valid lower capacity, while an invalidated provider qualification stops offers until qualified again. The owner selects providers/models and requested concurrent sale slots with existing per-pair deals and prices in seller/config. Aggregate funded slots cannot exceed verified shared CVM and provider capacity; status exposes actual applied allocation. No tokens for longer than T before or after the first gives a refusal without an invoice. On a buyer disconnection a successful finished answer is paid in full within the deal and the registration; a busy answer finishes the request at once and moves the session to a new deal at another seller, and the closed deal returns its money. A seller that answered nothing is replaced at once by a new deal at another seller, and without its TEE certificate nothing is charged. No request waits for the chain except for the order and the endpoint handover of a new deal at a session's first call or at a move (C2), and for the seller program's reads of a deal it does not know yet (P10). A deal without endpoint handover in time follows the S5 original buyer-principal-first and remaining seller-backing waterfall, conditional on the funded actual native obligations/five-day window, and counts as a failure of its seller; a handover with a bad miner signature is refused, and a bad buyer key gives a void handover that is not the seller's failure (S5, S9, C1). After a restart the buyer client resumes its sessions from the keys on its disk (C9). A repeated certificate does not change the counters; a refusal certificate sent by the buyer counts once and belongs to the seller that signed it. The invoice is paid by the three token counts and the seller's three prices; an answer with a malformed command is paid and gets its own outcome; the seller choice, the session mapping and the money kept ahead in each deal follow §8.1. On a switch the tests check that every attempt with a certified result is paid and that an attempt ended by a refusal, a silent seller or a certificate after the closing time is not (§8.1).
10. **Deployment module (§6).** The miner on the VPSBG machine of a deployment answer registers; a miner on another chip gets a registration refusal; the answer of an unregistered module is refused, and a module answers no order of another module operator's order contract. The registration of the module itself passes only with an AWS attestation document: an enclave in debug mode, a foreign signing root or another image measurement give a refusal; the module image is built reproducibly from the code stored on-chain.

**Minimum working release:** two platforms (TDX and SNP), the verifier contracts and the seller wallet that holds the registration, the miner with a provider plugin and the seller program of this repository, and an end-to-end scenario with that seller program and the buyer client. The provider proof is the deployment module in AWS and VPSBG per §6.

## Sources

[1] The attached "Recap", §2 and §6.

[3] [dstack Security Model](https://github.com/Dstack-TEE/dstack/blob/next/docs/security/security-model.md) — application measurements, state, disk rollback limits.

[4] [dstack Security Best Practices](https://github.com/Dstack-TEE/dstack/blob/next/docs/security/security-best-practices.md) — pinned images, keys, settings.

[7] [Phala-Network/dcap-qvl](https://github.com/Phala-Network/dcap-qvl) — Intel SGX/TDX, offline collateral, Rust/no_std/WASM.

[8] [virtee/sev](https://github.com/virtee/sev), [SNP verification implementation](https://docs.rs/sev/latest/src/sev/firmware/guest/types/snp.rs.html) — AMD SEV-SNP and pure-Rust `crypto_nossl`.

[9] [dstack AMD SEV-SNP](https://github.com/Dstack-TEE/dstack/blob/next/docs/amd-sev-snp.md), [dstack 0.6.0 changelog](https://github.com/Dstack-TEE/dstack/blob/next/CHANGELOG.md) — image, launch parameters and SNP attestation.

[11] [AWS: AMD SEV-SNP for Amazon EC2 instances](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html) — VCEK on Dedicated Hosts, VLEK on shared tenancy.

[12] [Flashbots: Mind the Gap — Where TEE Attestations Fall Short and Why Do TEEs Need Proof of Cloud](https://writings.flashbots.net/mind-the-gap-tee-poc) — Google vTPM certificates, MAA, Intel POE, bare metal.

[13] [Proof of Cloud: Data Center Execution Assurance for Confidential VMs, arXiv:2510.12469](https://arxiv.org/abs/2510.12469) — DCEA, a prototype on bare-metal TDX in Google Cloud.

[14] [Enclaive: Attestation Azure, GCP and AWS really implement](https://docs.enclaive.cloud/confidential-cloud/attestation-azure-gcp-and-aws-really-implement) — VCEK/VLEK and `CHIP_ID` at the three clouds.

[15] [Proof of Cloud Alliance](https://proofofcloud.org/) — the PPID/Chip ID registry, verification levels, participants.

[16] [Phala Cloud: Device Management](https://docs.phala.com/phala-cloud/key-management/device-management) — `allowedDeviceIds`, `device_id` from PPID, the owner of the list.

[18] [VPSBG: How to Rebuild the OVMF Firmware Used for VPSBG Measured Boot](https://docs.vpsbg.eu/how-to-rebuild-the-ovmf-firmware-used-for-vpsbg-measured-boot), [Introducing: Measured Boot & Secure Server Images](https://www.vpsbg.eu/blog/introducing-measured-boot-secure-server-images) — UKI as the kernel payload, a separate firmware, dependence of the measurement on the number of vCPUs.

[19] [vpsbg/ovmf-measured-boot](https://github.com/vpsbg/ovmf-measured-boot) — the `OVMF_SEV_MEASUREDBOOT_4M.fd` firmware, its SHA-256 and the reproducible build.

[20] [virtee/sev-snp-measure](https://github.com/virtee/sev-snp-measure) — computing the expected `MEASUREMENT` from the firmware, the UKI and the launch parameters.
