# Deployment-order contract

`miner-order-contract` implements market rules R1 through R6 as an AVM
MessageIsolated Rust contract, one for each module operator. The builder
manifest defines the `miner.order` methods and their legal status codes. Build
and qualify it with the SDK bundle and the runtime pinned in
[`../avm-sdk.json`](../avm-sdk.json).

The init data is the 320 raw bytes of the ten package ids (K1), from which the
contract computes the code store's address. The module operator's address is
`{owner_id, owner_id}`, from the ACDP deployment's `owner_id` (K1): it is a standard
wallet or the GOSH multisig, the first contract of its DApp. The multisig deploys this
contract into the GOSH DApp, the code store's. Initialization is
permissionless because the K1 address binds those constructor inputs.

Each method accepts one ABI `bytes` value containing its exact R5 JSON object.
Object field names must be strictly increasing in decoded UTF-8 order,
including objects nested in arrays. The contract checks the original input
before typed decoding; it does not sort an incoming request. Senders must encode
their objects in this order. This does not change the private state encoding.
The pinned ABI metadata grammar cannot list the single-segment name `receive`.
Its handler and numeric selector, derived from the unchanged name `receive`,
remain callable with canonical messages carrying ABI bytes for `{}`. This one
method is omitted from ACAB metadata, so generic ABI tooling cannot encode it
by name at this pin; the runtime dispatches its numeric selector directly.
The contract rejects missing, duplicate and unknown fields, invalid integer
ranges, noncanonical release ids and invalid hosting lists. State is an ABI
`bytes` value containing private JSON with the owner, code store, hosting list,
u64 order counter and admitted release ids, each with its `retire_at` (the u64
maximum while it is not retired). The ABI bytes payload starts with
the raw 32-byte deploy owner key, followed by that JSON. The descriptor declares
`owner_key_offset = 4`, after the ABI bytes length; initialization writes the key
and every state replacement preserves it. SDK external admission accepts only
that signing key and rejects external value. Other callers use internal wallet
messages. This does not replace the contract's full internal-address checks for
the operator and code store. The contract emits external events
with its address as the topic and the typed fields specified by R5.

The pinned runtime caps an external event's aggregate payload at 500 bytes.
For `miner.order.hosting`, the name, address topic and field name consume 90,
leaving 410 bytes for the hosting JSON array. The runtime rejects a larger
well-formed proposal before committing its state or event. Market rule R1 records
410 bytes as the supported bound for the stored compact UTF-8 JSON array.
A daughter entry adds `profile_sha256`, its hosting profile digest in lowercase
32-byte hex. A list with a daughter entry emits `miner.order.hosting_v2` with
`hosting_sha256`, the SHA-256 of the same stored compact array, instead; a
daughter order must name the profile of its entry, which the order keeps.

`miner.order.admit` accepts an ordinary internal call from the code store or
the operator. A new id returns `full` (1004) when its serialized state would exceed the runtime
patch budget after allowing for the maximum hosting list, counter and retirement dates.
A duplicate leaves the stored state unchanged. Either of them uses
`miner.order.retire` with `release_id` and the chain time `retire_at`: until then
the id stays admitted, and from then on it is not in the list. Retirement
of an absent id and an otherwise valid order for a retired id return
`not_admitted` (1802). The operator can then admit an id refused with `full`.
A refused call has no application effects. The runtime performs standard
failure settlement.

An accepted order keeps its price and returns positive change through `receive`
with ABI bytes containing JSON `{}`. A successfully admitted ordinary inbound
message has a zero reserve on an unsplit local-free route and a positive reserve
on a paid route. For a MessageIsolated wallet receiver, the reverse message uses
that reserve in the same immutable routing view. On either route, the change pays
its fixed outgoing funding, the reserve and the delivery fee of one SHELL (G6);
no message is sent when no positive value remains.
The runtime's owner route authorization restores the paid header and adjusts
the producer's retained balance. Transfer sends its requested amount and keeps
its fixed outgoing funding in the contract account, with `RECEIVE_RESERVE`, the
measured cost of the operator's `receive`.

The native acceptance tests exercise the real SDK decoder and output encoder.
The offline runtime expectations additionally require admitted WASM execution,
owner route accounting, automatic failure settlement and resource measurements.
A synthetic frame alone does not authenticate live ingress. The market's
standard wallet's MessageIsolated receive mode and execution budget, live chain
deployment and K2 `no_owner_package` publication remain separate integration
requirements. The change always carries `RECEIVE_RESERVE`, the measured cost of
the market wallet's `receive` (M G6, `.github/contract-memory/outbound-reserves.json`),
not the reverse reserve; the runtime commits it as zero on a local-free route.
The contract does not classify the route and has no destination-code or
route-query API.

The runtime qualification runner of this contract is not part of this repository; its
recorded measurements follow.

[`avm-memory.json`](avm-memory.json) records the measured call count, WASM
hashes, stack, ABI arena and linear memory. The integration stand collects
the maximal deployment constructors and the order, refund and upgrade
scenarios. It replays these scenarios with ordinary deployment artifacts
after resource selection. The measurement also takes every call of the runtime
qualification on the testing build, the largest states and bodies among them.
The arena must hold the with-code deployment input, including the WASM and
maximal constructor. A rebuild that grows the WASM requires a new measurement.

The accounting scenarios use the 10M FUEL fixture. The bounded resource cases
use the released stand configuration, which permits 1,031,871,955 FUEL per
message. The measurements cover the exercised calls. Signed ingress and live
deployment require separate qualification.

## Module daughters (R7)

`src/daughter.rs` implements market rule R7 with its R2 order form and R3
refunds for GOSH Sandbox daughter CVMs. Init keeps the K1 package vector; an
account without it answers `not_ready` (1005) to every daughter call. The state includes the admitted daughter releases with their ServiceBinding
digests, the newest serving module release and generation, and the pending
daughter orders. The first new daughter order on a drained account switches to
MO02 indexed storage (MO03 for a configured 388-byte Root vector); a legacy JSON account with outstanding daughter orders
retains its legacy representation until they settle and refuses new daughter
purchases during that drain. The native owner-key
prefix and call/event ABI are unchanged. MO02 has a 591-byte core (MO03 has 627 bytes, preserving `ROOT` + 32-byte account id) (including
ABI length and owner-key prefix), followed by JSON metadata of the exact
specified length, followed by 633-byte machine records in ascending order
number. The core retains the total of held prices. Machine operations binary
search only the requested row and patch changed bytes; order appends one row,
and transfer uses the aggregate held prices without walking the machine list.
Expired miner admissions are filtered before operations using admission
metadata. Completed records are removed by their exact range. The physical
state remains limited to 262144 bytes. Use `contracts/miner_order_state.py`
for the public diagnostic representation; the old JSON decoder alone cannot
read MO02. The fixed release budget must not be relied on for an undrained
legacy JSON account. `miner.order.admit_daughter` and
`miner.order.confirm_daughter_deletion` accept only the fixed K1 Nitro verifier;
`miner.order.retire_daughter`, `miner.order.daughter_delivered` and the
turnover form `miner.order.transfer{order,module_generation}` accept only the
code store; `miner.order.release_daughter` accepts only the lease frozen at R2;
`miner.order.delete_machine` and the refund form `miner.order.transfer{order}`
accept only the original ordering wallet. The daughter form of
`miner.order.order` carries the seller's signature over the canonical
DaughterOrder for the next order number. A refund asks for a callback whose
handler is the order number. Held prices and refund principal are not
transferable to the operator. Settled daughter records are removed.
