# Book pricing codec, fresh market #342 (BK10)

All samples are synthetic native **account data** fixtures. They start with
`ROLE_BOOK=1`; pass the remaining bytes to `BookState::from_bytes`. No keys
are real. There is one accepted format, with magic `BK10`; no legacy or
mixed layout reader. A stored offer has the SHA-256 of the canonical numeric
price list and its exact endpoint, not the price list itself.

The empty benchmark uses the 5320-byte initial header excluding the role.
The N2 numeric snapshot retains `invoice_s` in its 32-byte market control.
The benchmark grows according to its encoded numerical keys, in 80-byte
steps, before the fixed offers. A total stores N (u64 LE), K (u128 LE), effective length (u128 LE), its 65-byte seller
class, a u16 count and 27 bytes per key (kind/size/variant, count, paid).
There can be at most 441 canonical keys in each of 26 totals (current,
24 closed hours and snapshot). The effective-length sum adds 416 bytes
to the full benchmark payload; 80-byte alignment increases maximum
header allocation by 400 bytes before removal of the two u32 fields; the
fresh maximum is 313240 excluding the role. The original control and AVL indexes stay;
exact offsets are exported in `book.rs`. Pending deployments use a compact sorted
directory of fixed entries followed by contiguous exact S1 groups; its two
counts follow the failed-deploy count. Ordinary retained rows remain separate.

The fixed offer record is 763 bytes. A 32-byte rates digest at record
offset 241 (OFFER_DATA + 209) replaces the old 141-byte rate slot. The
provider digest, signed data, funding and endpoint remain in the record.

| file | native account data bytes | offers |
| --- | ---: | --- |
| empty.bin | 5321 | none |
| one-row.bin | 6084 | five kinds, one length each |
| two-rows.bin | 6084 | five kinds, two lengths each |
| three-rows.bin | 6084 | five kinds, three lengths each |

All offers are synthetic. The rate vectors use input/cached/write-short/
write-long/output = (3,1,4,5,9), then (4,2,5,6,10), then (5,3,6,7,11) if
present, with thresholds 32000/64000 for intermediate lengths and 131072
for the last one. The list includes SHA-256 of empty display text, a u16 BE
line count, and 15-byte BE numeric lines sorted by kind and length.

These vectors are independently translated from the checked-in BK9 fixtures.
The first byte is the role, then the four-byte magic `BK10`. The 40-byte old
market block starts at byte 567 (including the role):
`<IIIIQQII>` = `(300, 1200, 60, 3600, 7, 3, 50, 0)`. Delete only the second
and fourth u32, preserving the six values `(300, 60, 7, 3, 50, 0)` in
`<IIQQII>`; retain the preceding and following bytes exactly, except magic.
The old-to-new SHA-256 values are:

| file | BK9 | BK10 |
| --- | --- | --- |
| empty.bin | `e04388fca827e54c406f8ebef64440a3d1d2f80f88b1d88001b51dc87f60a41e` | `bf6154c2cb839aa84fb440ef9542709c35395f357b203986e43f7ec0eac2a7ec` |
| one-row.bin | `ca76d4b765385bc9ee0dc2c20cd537f8737221cca1f304a445a86f3a21966f1e` | `641aaa51e7df51ab4aa20bacf1fe4a9c164df0fd39a03c7d3981ef8023c3e206` |
| two-rows.bin | `f44108e74c3a8096c61bc121754b4ec954141a9047cff471204a06557527b227` | `bcf0b948aba802484e7897ed2cc29c08a9680c04f3b7f4d3738cb902ae9c4d0f` |
| three-rows.bin | `8352702b5f20d5ea506faccec8e27acaf0fd360f667bb1683e177560e193e12d` | `e06323d84bb25362cc7d92e07da95b54406a20b2ab5a205a2de04639c0ed11b9` |

Regenerate explicitly with `UPDATE_BOOK_PRICING_FIXTURES=1 cargo test
--test roundtrip book_pricing_whole_state_vectors` in the API crate.
Ordinary tests compare the checked-in bytes, reject old magic and appended
price lists, and check the whole fresh layout.

AVM1.2 (#348) changes only the synthetic native funding amounts, not BK10
layout or price lists. The old 6,966,816 base-unit deal network fee becomes
90,006,916,800 base units; independently replace its three u128 little-endian
occurrences per nonempty sample (liabilities, offer funds, slot backing at
615, 5710, 5735 including the role). Empty sample is unchanged. Current SHA-256:

| file | AVM1.2 BK10 |
| --- | --- |
| empty.bin | `bf6154c2cb839aa84fb440ef9542709c35395f357b203986e43f7ec0eac2a7ec` |
| one-row.bin | `1d8e6579df1666a95238af5f0dc144ca7fd73523e9cf622144f239b873599bf3` |
| three-rows.bin | `ab3943684dc38c01b88a01c4419952381f1dc908d128cbf2ce3ea52427b86c30` |
| two-rows.bin | `93ff42ba1f52dcaaec3b658c45d7528fc2e9bdfaec30a335a4d8bad298fa0239` |
