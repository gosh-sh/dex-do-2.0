# Shellnet fixtures of the event proof tests

Raw responses of the public shellnet Block Manager GraphQL (AVM SDK `release-0.7.2` `docs/network.md`), each fetched
once by a plain read without key or account.

The event block holds the AVM event `deploy.order` of the market's order contract
`1405fb015406821e827c5aedf7d9cc9864738c568d85bf1855f69b3cb9869a2b`. The node that serves it names its
source, `GET http://94.156.178.12:8602/v2/version`: acki-nacki `696d261e455c5488902abec38f995070b36e8a0e`.

The block's header carries the hash of the network's AVM config, so the proof holds only with that commit's
`specs/avm-vm/wasmtime-release-profile.v1`, which `src/wasmtime-release-profile.v1` copies, and with all system minters
of the network. These are the eight entries that the `shellnet` mode of `avm-node-mt-bootstrap` writes at that commit:
the NACKL, SHELL and ECC minters (`ansible/README.md`, "System minters of shellnet") and the AVM endpoint of the bridge
for currencies 1, 2 and 3, whose address and code follow from its pinned build (`shellnet_minter.rs`, `Build::bridge`).

## `shellnet-event-row.json`

- Fetched: 2026-12-19T10:25:54Z, `POST https://shellnet.ackinacki.org/graphql`.
- SHA-256: `aed14036a8e46819260751527c2309388027ca8ee81bdf2938581d905073fe34`.
- Query:

  ```graphql
  { blockchain { avm_events(src_account: "1405fb015406821e827c5aedf7d9cc9864738c568d85bf1855f69b3cb9869a2b", event_name: "deploy.order", first: 1) { edges { node { chain_order block_id tx_hash lt time seq kind event_class event_name src_dapp_id src_account topics fields { name type value } } } } } }
  ```

## `shellnet-event-block.json`

- Fetched: 2026-12-19T10:25:54Z, `POST https://shellnet.ackinacki.org/graphql`.
- SHA-256: `03f09f342aa442615c07ff47862792ab992bd7b70e625362908131984199ce55`.
- Query:

  ```graphql
  { blockchain { block(hash: "3950ae411734e09fdb3be613396168db2c51e92b974e78c9963b33b0e3d6d6f5") { block_id seq_no thread_id data block_merkle_tree_leaves attestations { block_id parent_block_id envelope_hash target_type aggregated_signature signature_occurrences } } } }
  ```

## Shellnet bridge upgrade

Saved Block Manager responses from 27 December 2026. Each rowN.json is paired
with blockN.json by block ID. Pair 1 precedes the bridge update at 16:14:35 UTC.
Pairs 2, 5 and 11 follow it. Row 11 is deploy.order 53.
