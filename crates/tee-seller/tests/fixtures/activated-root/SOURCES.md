# A mining root that changed to a fresh market

The `mining_root` contract of this repository, built with `shellnet-hybrid`, wrote both states. It ran natively on the data
of the live Shellnet mining root, read without a key before that root changed:

- `settled.bin`: after `activate_market`, `set_params` and the first member of the new Boosts (role `0xdc`);
- `pending.bin`: the same, after the first reward report of the next epoch (role `0xfe`, a population not prepared yet).

`network.json` holds the GOSH account and the K1 init data of the fresh market. The package ids of its Wallet, Boosts and
parameters are the repeated bytes `71`, `72` and `73`; the others are those of the old market.
