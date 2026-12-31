# tee-market-api

Shared declaration of the market contracts of the
[market canon](../../specs/TEE_Market.md) and the programs that talk to them
(seller program, buyer client): init data, call arguments, stored state,
method selectors, the §3.2 status table, event names, the TMU5 certificate,
the K1 addresses and the G1/G3/G8 arithmetic. The contracts in
[`contracts/`](../../contracts/README.md) and their stand codec
(`contracts/market_codec.py`) use the same layouts.

The crate is `no_std` (with `alloc`). Dependencies: BLAKE3 for K1 account ids
(the `blake3` crate on native targets, the AVM SDK's precompile on
`wasm32`, see `src/blake3.rs`) and, on `wasm32`, `avm-contract-sdk`.

## Contents

- `method`: the selector of each call, the first 8 bytes (little-endian) of
  the BLAKE3 hash of its name, as in the published ABI (`market.order`,
  `stream.invoice`, `wallet.send`, `wallet.paid`, ...).
- `status`: the one status table of §3.2. Shared codes `1001` unauthorized,
  `1002` malformed, `1003` not_active, `1004` full, `1005` not_ready,
  `1006` closed, `1007` not_covered; verifier `1101`–`1103` and
  `1200 + n` for the verification core's `VerifyError` n; book `1301`
  no_offer, `1302` terms_changed, `1303` bad_offer; stream `1401` bad_cert,
  `1402` not_expired; wallet `1601`–`1603`; `miner.order` `1801`–`1803`.
- `event`: the event names (`tee.offer.stored`, `tee.request.closed`,
  `tee.deal.ended`, ...).
- `types`: the records (`StreamTerms`, `StreamState`, `BookState`,
  `PaidArgs`, `DealOpenedArgs`, `Ids`, `Shared`, ...).
- `Certificate` / `Tmu5`: the miner's TMU5 record, a 113-byte fixed
  preimage prefix and six bytes per used line, plus a 64-byte Ed25519 signature
  over its SHA-256; `Certificate::fields()` parses the variable preimage and `Tmu5::preimage()` builds
  it. The `context` of a
  request is G1: `SHA-256("tee-market/v1/context" ‖ 0x00 ‖ stream ‖ u64be(n))`
  (`context_preimage`).
- `k1`: every contract address, computed from the package id, the owner id,
  the salt and the BLAKE3 hash of the init data, exactly as the runtime does;
  each receiver checks a sender by recomputing its address (`k1::stream`,
  `k1::book`, ...).
- `economics`: G3 amounts and reserves, the G8 commission (0.5 %, rounded
  up), the maximum token-line opening deposit, exact variable Stream storage funding and invoice payout from actual available balance.

## Wire format

Little-endian integers, fixed-size byte arrays as is, `Option` as a 0/1 tag,
`Vec` and byte strings with a u32 count. An address is 64 bytes (DApp id,
then account id). Each call is its own ABI method; its body is the matching
`*Args` record prefixed by its u32 byte length (`Encode::to_body`,
`Decode::from_body`). State and nested records retain `to_bytes`/`from_bytes`.
No stream signal has an extra tag. A model and its canonical pricing method (0–7)
select a separate Book. `Rates` contains a SHA-256 commitment to the display text,
a big-endian u16 number of lines, then 15-byte records of `(kind, size, variant,
up_to, price_per_million)`. Only the numeric list determines the method and price.
`InvoiceArgs` carries registration, one signed G12 list (1–1024 rows, each 21
fixed bytes plus six per used line), and one 64-byte signature. `ClosedArgs`
carries report_hash, actual amount, commission_bp, the exact list, seller_wallet,
canonical Rates and provider_id. `RefusalArgs` carries one variable TMU5
certificate (empty usage). `PaidArgs`, `DealOpenedArgs` and `DealEndedArgs`
carry the Book's flags; the Stream derives them from its immutable Rates.
Fresh Book snapshots use BK10, retaining only an offer's rate commitment and
actual comparable paid statistics per numeric key, plus the exact sum of each
paid row's effective pricing length per hour. Pending and failed deployment
metadata is a sorted directory with each exact S1 group contiguous, so native
callbacks need not traverse the whole retained state under the fixed budget.
See [native fixtures](tests/fixtures/book-pricing/README.md).
`FundArgs` contains payer; `market.next` takes exactly one 64-byte `Address`,
the stream destination. Old wire formats are not accepted.
Events carry their fields by name; the field layouts are in
`contracts/gen_abi.py` and the published ABI of each contract.
