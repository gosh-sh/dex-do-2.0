# Exchange wallet for AVM

A plain wallet controlled by one Ed25519 key. It has no market logic, so it can
serve as a custodian of `../exchange-multisig-avm` or hold funds on its own.
Build and test it like the multisig with the pinned AVM SDK and Rust 1.99.1.

## Deploy

- `owner_id` = the key, `init_data` = the same 32-byte key; any salt.
- State: `EWAL\x01`, the key (owner-key slot, offset 5), the last nonce (u64 LE); 45 bytes.

## Calls

| Method | Who | Effect |
|---|---|---|
| `exchange.send` | an external message signed by the wallet's key, nonce above the last one | sends one internal message; errors 1100 (wrong caller or nonce), 1200 (malformed) |
| `exchange.receive` | anyone | the balance grows; the state does not change |

Arguments of `exchange.send`: destination (64 bytes), `fuel_fee_shells` (u128),
method id (u64), currency count (u8, at most 16) with sorted unique positive
`(u32 id, u128 amount)` pairs, body length (u32) and body. `codec.py send '<json>'`
encodes them; `codec.py state <hex>` decodes the state.

The network admits an external call only under the key in the owner-key slot,
and the destination pays its fees, so the wallet must hold SHELL. External
messages carry no value. Code upgrades, deploys, callbacks and unknown methods
are refused with 1202.

```bash
make check
make build
```
