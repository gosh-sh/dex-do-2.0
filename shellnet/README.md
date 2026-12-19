# DEX.DO 2.0 on Shellnet

Shellnet is the public Acki Nacki test network. This page shows what DEX.DO 2.0 runs there now and how to use it.
Everything on Shellnet is a test: its SHELL is free, and the network can be restarted, which removes every account.

| I want to | State | Where |
|---|---|---|
| Get test SHELL and create a wallet in the test market | Works | [Create a wallet](#create-a-wallet) |
| Deploy my own copy of a market contract | Works | [Deploy a contract](#deploy-a-contract) |
| Read accounts and events | Works | [Read the network](#read-the-network) |
| Run the miner, the seller and the buyer | Works on your computer | [Run the miner locally](#run-the-miner-locally) |
| Order a miner or a sandbox host on the shared machine | Not open yet | [Miners and sandboxes](#miners-and-sandboxes-on-the-shared-machine) |
| Buy inference from a live seller | Not open yet | [What is missing](#what-is-missing) |

## Current status

Run `python3 -I shellnet/status.py` for the status at this moment. The block below is its last saved output.

<!-- status:begin -->
**Checked at 2026-12-19 10:26 UTC:** 32 of 32 accounts active, 5 of 5 nodes up.

### Nodes

| Node | State |
|---|---|
| `https://shellnet-0.testbk.ackinacki.org` | up |
| `https://shellnet-1.testbk.ackinacki.org` | up |
| `https://shellnet-2.testbk.ackinacki.org` | up |
| `https://shellnet-3.testbk.ackinacki.org` | up |
| `https://shellnet-4.testbk.ackinacki.org` | up |

### System contracts

| Contract | Account | State | Use |
|---|---|---|---|
| SHELL minter | `51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896` | active | Anyone gets test SHELL here |
| ECC minter | `f722f0ad15ae9cca1e32dd9bb34cd0b89617d3554d0813d6651c8321169ffdd7` | active | Test NACKL, SHELL and USDC; its ABI file is not published yet |
| NACKL minter | `0c645e8bb3606e494feaabc3c5b185afd572c0b60936030477fcc84cf5d2f812` | active | Pays mining rewards; only its owner can call it |
| Bridge | `863252081c38419430f4b7d2121517f31371f448ff884b2d12d0338513b6a01a` | active | AVM side of the bridge to the TVM |

### The test market

| Contract | Address | State | Use |
|---|---|---|---|
| GOSH multisig | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766` | active | Owns the market; the owner id of every market wallet |
| order contract | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766:1405fb015406821e827c5aedf7d9cc9864738c568d85bf1855f69b3cb9869a2b` | active | Orders of miners and sandbox hosts |
| book gpt-oss-120b | `d06d2d3e1c8fa9090efb4d5439cbc42512b08fc9001148f6572dfddf6528bad2` | active | Offers and orders of the model gpt-oss-120b |
| code store | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766:34b7939097575bbcfcc88d1354919552459538b64b9d1b45344b64b8f1872f4e` | active | Admitted releases; holds synthetic test releases |
| parameters | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766:544fe67c8d9d3ff33a15618364e8ad3f3dc9ef3cf5de0b1c4dc298708983b74d` | active | Market parameters |
| mining root | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766:868623786b9ee1c15228a3b1c31e6cd3bb42565574059997d8a680856cdb261e` | active | Mining root; not connected to the NACKL minter |
| mamaboard catalog | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766:85d9f5b31cc505792be8cc641c765f0bf97b6a4c9330ec3a0542079cd0c4eee1` | active | Mamaboard prices |
| SNP verifier | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766:3b19f50851d93b127c9e43662d110f7901a4b9e494da730c1f845a6611ac81de` | active | Test policy |
| TDX verifier | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766:0adde69c9052ee1e8dd974b285af01f3a2f6a6746caf7f2765d436740b456e8c` | active | Test policy |
| Nitro verifier | `9536d30d73e2fb1aa5e5426cedfbb4df7c49c539a85138863dc611fe3bfc9766:56fa49d254b7cdfed19cdf8a446c764d73efa36cf412040c81af51eb0820eddb` | active | Test policy |

### Published contract code

| Contract | Source | Account | State | Use |
|---|---|---|---|---|
| wallet | [`contracts/wallet`](../contracts/wallet) | `6b58a1da836f6f26309491060de2abc1c26ceff15848459ead0efa6b29e8e240` | active | User wallet; deploys its own Boosts |
| book | [`contracts/book`](../contracts/book) | `8482872c3ed10142da8ff54f2517401c76ec6ed4122f612db4cd4f862a377662` | active | Offers and orders of one model |
| stream | [`contracts/stream`](../contracts/stream) | `de347d278dcecf732626ffcbf827760af579ab8a615499048eb64639b800312a` | active | One deal between a buyer and a seller |
| boosts | [`contracts/boosts`](../contracts/boosts) | `4ed80cc72b39b89e83806488460fceb1d612e3967e4866292b546c6c5a6ecfa8` | active | Boosts of one wallet |
| miner-order | [`contracts/miner-order`](../contracts/miner-order) | `016d90b2c7fb1892e755b4a663c15cbeca22cc45372a2e248a3848c6a9522945` | active | Orders of miners and sandbox hosts |
| sandbox-order | [`contracts/sandbox-order`](../contracts/sandbox-order) | `10037a53973d8bf5b5ae66ec7ede6f3e43e64702ee48d88b591b817af83dd572` | active | One sandbox rental |
| sandbox-service | [`contracts/sandbox-service`](../contracts/sandbox-service) | `3c89a026dd5bba3235bc924f9e3f4766759121120ea083182ddc887d9879fa28` | active | A seller's sandbox settings |
| tee-verifier-snp | [`contracts/tee-verifier`](../contracts/tee-verifier) | `1eba94686e6f11cd683c946fbeac5cb28ee400203d69584f6efdc16fc7e11dcd` | active | AMD SEV-SNP verifier, test policy |
| tee-verifier-tdx | [`contracts/tee-verifier`](../contracts/tee-verifier) | `90a18415b1880fde2c4a6569c3a05e9520e6a0bf2faa6d3f4986f489cee13c7e` | active | Intel TDX verifier, test policy |
| tee-verifier-nitro | [`contracts/tee-verifier`](../contracts/tee-verifier) | `4311ed2aaec4fe6f0492a79da634fbeb77b236315ef280c4a6203704bbe26bce` | active | AWS Nitro verifier, test policy |
| code-store | [`contracts/code-store`](../contracts/code-store) | `9295c8e49f7b3739292452b05e84330cec1d44f752cd819c96361aebdfa37437` | active | Admitted releases |
| parameters | [`contracts/parameters`](../contracts/parameters) | `3cf288de606066c1e1501acf6a6a84fd7eb08d805b33220735308e2056fe4128` | active | Market parameters |
| mining_root | [`contracts/mining_root`](../contracts/mining_root) | `64a148b84b9e7b85afbe46c6b1f838f09234397d3fd19ce4f1b4f599cc05af69` | active | Mining root |
| mining-vote | [`contracts/mining-vote`](../contracts/mining-vote) | `787170d6cc361cddd52f1c0e090c6bb5940492c1f645a66db86010894280e19a` | active | Mining votes |
| mamaboard-catalog | [`contracts/mamaboard-catalog`](../contracts/mamaboard-catalog) | `f7119bf095cd745103173beea49417e16c9ac63aaecee4f7fc6dbd2367af7c0d` | active | Mamaboard prices |
| nackl-minter | [`contracts/nackl-minter`](../contracts/nackl-minter) | `2509dfd7e78d974f750a8c18213fe29298ca85fae22d838703350cd75fd4077c` | active | NACKL minter code, ordinary build that cannot mint |
| exchange-wallet-avm | [`contracts/test-support/exchange-wallet-avm`](../contracts/test-support/exchange-wallet-avm) | `31b9dea8b530365e51284dd790bee32f380959ee16678cb44f9911534f2340d1` | active | Custodian wallet of the GOSH multisig |
| exchange-multisig-avm | [`contracts/test-support/exchange-multisig-avm`](../contracts/test-support/exchange-multisig-avm) | `430820d704be41765d579713a1277e363c7417fc25aaffb3117c8a35b2b6ed71` | active | GOSH multisig |

<details><summary>Package, code and WASM ids</summary>

| Contract | Package id | Selected code id | WASM hash |
|---|---|---|---|
| wallet | `827f15cb3c6c878e0b0c89e87752e19922af020baa4553fe051bf0d4a7faa9be` | `534303421e4222f25c13e1e255457bb602ca60ab79b8cf3129fd3d2f497025f6` | `1b3900aa6b6a9f13a6a7f480285da7da6d0d417f2eba3e98015ff7d1752a7676` |
| book | `4359170453df54e7ddd51cc16b95ac49db4ff885457c55f98d3edc9fc3d29dcd` | `3a96e61243d1206eee5365b9481a252a0a5574b8860f364d858f6e466eb0944e` | `34b903896c4a996e00b968649c92382d61d22d9942635d94618588481ba56adc` |
| stream | `26d57965dd9cce123f7e440c897ebacf58c035f827ab604cea280e08efc1807e` | `1b40f58b17598d12a53b1467dd6a5e60f0c789bb9e02a3c0669eb9820f213273` | `eb6d5c6fd716bffe4288525179895c2f6db57a91d9716a8f2f497f7d13a8c77f` |
| boosts | `4f78bf541aafd916a67bba7c261408fc4ce286d0fe66ce04c794d76627f99d31` | `280a69cbfa30ec8272b68b1b32180d275f991b0fb0e096aac20f0334523d26d3` | `3495bdffa4a15bf3efe7ff7eff4824a81b9401e1367cfd8bfdd4b275d2c2d478` |
| miner-order | `535088a16451e7e992769d608950e529bb41f9122defe366612448528e6e9fc8` | `37edaf8f70eb1214d641870a8a98a43acc83aae4ca5f286e0063d81bcae34537` | `563e1814db312ee9e2c116e89b5fb3e6cb062411a8e9b16063219f18cad7bfac` |
| sandbox-order | `3b45d6c9ffe60186327800f9a3549bd2d48d74dfb1479f9df53f3028fcb43a19` | `b136c579ab061fca29ce1e1ae70326fd7b573ad095cb6dacc30b0acff65de2e8` | `dc8e674662f15392cb392612d5ae5fe18610332b2eea5118db783aef46950967` |
| sandbox-service | `a8156ac55201120cf33ebf9ddb0a04a79bd282fe853666c370a4ef71ce094973` | `dc09ceebe57605963f67c25265904863042106a7e9c1338527ca6615b91e8815` | `88c76ac40e6edb1fe87a500ed37e71b3d98ae4a837d1402ba9788de4142d8202` |
| tee-verifier-snp | `d9aa9881c01e63acf9d796a89ac1e0e4c20798b67a349d4be50a7ab8e6316d76` | `acda9a9972f22b28e3d38a16577c84b1c4adb887c0a01a5ab0fe866ff31ead6e` | `4686787c75e8cabae6e17aaebe062bce5cab7b23dbaa32cd5b5b1c5067a0de8a` |
| tee-verifier-tdx | `7fa7aa22cd9ae6f7c15ed2cbbd31a4371b8080f10debc059dbfd314b73a7e2ef` | `e578beb441e1e75d609c284ba0b6b250626516b67638ba0d63775e7c429aba82` | `e47c21af1a6311ffd33b5fa2145332241c1b15b0fecfade5c63ecb874dcb7d03` |
| tee-verifier-nitro | `b1a48fe259c3530e4950715d6ed30546bdf696d00211910b0f9d8a23fd84f96a` | `239ad497386c299f917449abbbb6c78fded824d25fff4f9293cfac7f38727e73` | `74b29d6863ea2f058c6e1a6405c9d9bd87354d24258b5cd6b66d30fe699bf105` |
| code-store | `92495a3f2d58f7622eb8e7af5685974b316eb901451d2ba81467ce22034152ec` | `b04f6745097e413dd65ea12d8c6b08120a527bbd871efe4b5e23d653c00b1550` | `645777f22c8123ecb52fa99cc53f8e0c7f7fdd9506354cbbb80d2f23e262f72e` |
| parameters | `2ea830e1c6e71cc9ca3569fbedb505421de8184ee5d640a5af736d338c783eb8` | `61c6cbbcc2394f0141dc638783e67413d23a45ad616bfdfc911f948eda4567cb` | `cc927e676b57105144cac870cb46adf7f5f53298ac244898f983dda8103e00ca` |
| mining_root | `7c52811530cab5bfab7f9532aa1cbc4b4859902781bbb8b9a89e16914d95a3a4` | `80289ad6c437eb5b79a44415d34cf75a37b0b8ac7c2577fe4aece8d03be8c963` | `0cd0f52f158dd429f3ce1cd1c0371612ff49269d02bc480024d00d11609e128a` |
| mining-vote | `cb1cf91f9b5ffad195dc069b0619214c5d3f1c11ddec2dfd97252ffee5ade76f` | `c05b7b128f300121b00d641175274ef5eeec64046ad2abeb56760d91f23d3f6b` | `90af5d10f6fda462afb0812e789010b9e6a31ec796aa438aab953b73e60fb30d` |
| mamaboard-catalog | `d03999ca90cacc5050e60736858dd574fa77c8da086bfc5a03cb0fe298715421` | `0a1dc3a00b55d259f4d8cd1bd8ac13726cbc0568207026712ad340a84ec99308` | `8a877582042edc7e33a68fec2015f6af0102a7e65e25329b82f343c188d9fc20` |
| nackl-minter | `52f7bcac64859c9c4571203d25ad05ce07a291493b3c4501511e46c943b652ef` | `9c1613424509681b8c8c5b72fd2ce3d98b9fead1a4d049253eb02c206f1daf7c` | `86e95320d01107de98d3e4d9dffd5b1ac5e7ef6d7b44cb8190836016747afbb7` |
| exchange-wallet-avm | `c8d7d99ebe4bb52674fe9119bd43b3712fd731e1f7ff957f7248e719a06bcce9` | `83205e7913ef1e8f484400270c9583142f74382db363ebb3eaecdd273fe1a161` | `6a4a52f66e262395f0a517263256c86b1fb26e388c490e9cd212e1fa4c3f54d0` |
| exchange-multisig-avm | `4ad5ec96c63e0d5a4461eabdf5e125ba2986ce09861ddeff5acb5845b1420c41` | `e0381f81cf437e58b585f01fe8cd5d7aa2d0ba792dcf6f77d665dd9fe203eace` | `fd66f8fee88882a02f759a07a483c30edae108984b452f402a19ddfe3382f19b` |

</details>
<!-- status:end -->

**The test market** is one complete DEX.DO 2.0 market: the GOSH multisig deployed its contracts, and a wallet made on
this page belongs to it. Its TEE verifiers are built with a test policy: they accept synthetic evidence and prove
nothing about real hardware.

**Published contract code** lists publication copies. They put the exact code of this repository on the network, so that
your deploy can name that code instead of sending it. They do not form a market together.

## Connect

| Purpose | Address |
|---|---|
| Read an account | `GET https://shellnet.ackinacki.org/v2/account?account_id=<account>&dapp_id=<dapp>` |
| Read blocks, accounts and events | `POST https://shellnet.ackinacki.org/graphql` |
| Send a message | `POST https://shellnet-N.testbk.ackinacki.org/v2/avm/messages`, N from 0 to 4 |
| Read a message's state | `GET https://shellnet-N.testbk.ackinacki.org/v2/avm/messages/<message hash>` |

An address is `<dapp>:<account>`, two 64-digit hexadecimal ids. An externally deployed contract starts its own DApp,
so both ids are equal; the tables show such an address as one id.

`shellnet.ackinacki.org` does not take AVM messages. Send them to a node; a node that does not produce the block names
the one that does, and the tools below follow it.

### Install the tools

You need Linux x86-64, Python 3.11 or later, `curl`, `jq`, `openssl` and [rustup](https://rustup.rs). The contracts of
this repository are pinned to AVM SDK 0.7.2:

```sh
git clone https://github.com/gosh-sh/dex-do-2.0.git
cd dex-do-2.0
curl -fLO https://github.com/gosh-sh/avm-sdk/releases/download/avm-dev-8fd9a745b2cd-sdk-5f7d218ca7d9/avm-sdk-linux-x86_64.tar.gz
echo "d1d4f8ed58d0a28bf16bcf6d952852d3356add70738ba40155f85b8847e07d17  avm-sdk-linux-x86_64.tar.gz" | sha256sum -c -
export AVM_SDK="$HOME/avm-sdk-0.7.2"
mkdir -p "$AVM_SDK"
tar xzf avm-sdk-linux-x86_64.tar.gz -C "$AVM_SDK" --strip-components=1
export PATH="$AVM_SDK/bin:$PATH"
rustup toolchain install 1.99.1 --target wasm32-unknown-unknown
```

This SDK sends plain HTTP and the nodes serve HTTPS, so keep the forwarder running in a second terminal. It listens on
`127.0.0.1:18603` only, sends each message over HTTPS and follows the block producer:

```sh
python3 -I shellnet/forward.py
```

AVM SDK 0.7.5 will send HTTPS itself. With it, skip the forwarder and use
`AVM_ENDPOINT=https://shellnet-3.testbk.ackinacki.org`.

## Create a wallet

```sh
bash shellnet/create_wallet.sh
```

The script makes a key, mints 10,000,000,000 test SHELL to the wallet's future address, deploys the wallet into the
test market and reads it back. It takes about ten seconds after the first build:

```text
wallet dc50...8d23:dc50...8d23
state active
SHELL balance 4999799979
code 1b3900aa6b6a9f13a6a7f480285da7da6d0d417f2eba3e98015ff7d1752a7676
```

The key and the output of every command are in `~/.local/share/dex-do-shellnet`. Keep that directory private. Run the
script again to continue an interrupted run, or give it another directory for another wallet.

What to know when you deploy a wallet yourself:

- The salt is the Ed25519 public key that signs the deploy. Another salt is refused.
- The owner id (`--owner-id`) is the account of the market's GOSH multisig. It decides which market the wallet is in.
- The wallet deploys its own Boosts contract at init and needs more than 5,000,000,000 SHELL for it. Less fails with
  status 56, `VM_INSUFFICIENT_BALANCE`.
- The init data is the 352 bytes of the eleven package ids, in this order: `book`, `boosts`, `code-store`,
  `miner-order`, `mining_root`, `parameters`, `tee-verifier-nitro`, `tee-verifier-snp`, `tee-verifier-tdx`, `wallet`,
  `mamaboard-catalog`.

### Get more SHELL

Ask for the whole amount when you create the wallet. The minter cannot add SHELL to a deployed wallet: the wallet takes
incoming SHELL only with a message body, which the minter does not send.

```sh
SHELL_AMOUNT=200000000000 bash shellnet/create_wallet.sh ~/.local/share/dex-do-shellnet-2
```

A seller needs a large balance: one check of the chip vendor's certificates costs 100,000,000,000 SHELL.

### Mint to another address

Anyone can call the SHELL minter with any key, for example to fund a contract before its deploy:

```sh
M=51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896
avm-local-stand network-call --endpoint http://127.0.0.1:18603 \
  --wasmtime-profile "$AVM_SDK/profiles/wasmtime-release-profile.v1" \
  --key ~/.local/share/dex-do-shellnet/wallet.key \
  --address "$M:$M" --acab "$AVM_SDK/examples/wallet/shellnet-shell-minter.acab" --method shellnet.mint \
  --args-json '{"destination":"<dapp>:<account>","amount":10000000000,"fuel_fee_shells":1,"method_id":6078889363790058313}' \
  --fuel-fee-shells 100000
```

`"status": "consumed"` in the output means that the network took the message. Read the account to see its effect.

## Deploy a contract

Build in the contract's own directory, where its toolchain is pinned. `miner-order` and `mining_root` need
`RUSTUP_TOOLCHAIN=1.99.1` in the environment.

```sh
cd contracts/parameters
avm-contract-build build --manifest-path Cargo.toml
```

The build writes `contract.wasm`, `contract.acab` and `contract.descriptor` to `target/avm`. A build of unchanged code
gives the same WASM hash as the status table. Then deploy in three steps:

```sh
deploy() {
  avm-local-stand network-deploy --endpoint http://127.0.0.1:18603 \
    --wasmtime-profile "$AVM_SDK/profiles/wasmtime-release-profile.v1" --key dev.key \
    --wasm target/avm/contract.wasm --acab target/avm/contract.acab --descriptor target/avm/contract.descriptor \
    --salt-hex "$SALT" --init-json "\"0x$INIT\"" --fuel-fee-shells 100000 "$@"
}
deploy --committed --quote-address   # 1. prints the address
                                     # 2. mint SHELL to that address and wait for the balance
deploy --committed                   # 3. deploys; the account is active in seconds
```

- `--committed` names code that is already on the network: everything in the status table. For changed code replace it
  with `--package-owner-key pkg.key`. The code is then published first and the account is active after about two
  minutes.
- A key file holds 32 random bytes as 64 hexadecimal digits: `openssl rand -hex 32 > dev.key`. The deploy key and the
  package owner's key must differ.
- `INIT` is the contract's init data in hexadecimal, empty for none. The market contracts take the 352 bytes of
  package ids described above.
- A key deploys to one address once. Repeating the deploy returns `NonceReplay`.
- When init fails, the fee is charged, the account stays `no_code` and the network does not show the reason. Repeat the
  deploy on the SDK's local stand (`avm-local-stand init`, `fund-user`, `deploy`), which prints the status.

## Read the network

```sh
python3 -I "$AVM_SDK/examples/wallet/shellnet_read.py" account https://shellnet.ackinacki.org <dapp>:<account>
python3 -I "$AVM_SDK/examples/wallet/shellnet_read.py" events https://shellnet.ackinacki.org <dapp>:<account> <event name>
```

Balances are listed by currency id: 1 is NACKL, 2 is SHELL and 3 is USDC. The event names of a contract are in its
`avm-contract.toml`.

## Run the miner locally

The miner, its HTTPS provider fixture and the seller and buyer tests run on your computer without Shellnet and without
TEE hardware:

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --manifest-path bench/Cargo.toml --bin mock --target-dir "$CARGO_TARGET_DIR"
cargo test --locked -p tee-miner
```

To write an application, start with the [buyer SDK](../crates/tee-buyer/README.md) or the
[seller SDK](../crates/tee-seller-client/README.md).

## Miners and sandboxes on the shared machine

**Nobody answers orders on Shellnet yet.** The order contract accepts and keeps the payment for `vpsbg`, but no
deployment module runs there permanently, so an order sent now stays without an answer. [What is
missing](#what-is-missing) lists the open parts. This section describes the test deployment that is already implemented
and that Shellnet orders will use.

The test deployment has one AMD SEV-SNP machine for everyone. Miners and sandbox hosts take turns on it:

- The deployment module starts **at most one deployment every 30 minutes** on this machine.
- An order that arrives earlier stays open. It is not refused and needs no new payment. The module deploys it once the
  30 minutes have passed.
- A new deployment replaces what ran on the machine. Use your miner or sandbox before the next order is deployed, and
  do not keep anything on it that you need later.
- Miners and sandbox hosts share this one interval.

The steps of an order:

1. Create a wallet and keep enough SHELL in it for the order price.
2. From the wallet, send `miner.order.order` to the market's order contract with the hosting provider, the release id
   and the price. A sandbox host is another release id in the same call.
3. The order contract emits `deploy.order`. The deployment module, which runs in an AWS Nitro enclave, reads it and
   installs the release on the machine.
4. The module sends its signed answer through the Nitro verifier. Your wallet then receives `tee.machine` with the
   machine's address, or `deploy.order.failure`.
5. Check the machine's attestation with the [seller SDK](../crates/tee-seller-client/README.md), give it your provider
   key and publish an offer. For a sandbox host, configure the rentals with the same SDK.

The order contract is described in [its README](../contracts/miner-order/README.md), the sandbox in
[GOSH Sandbox](../specs/GOSH_Sandbox.md) and the machine images in [deploy](../deploy/README.md).

To deploy on your own machine instead, you need a server with AMD SEV-SNP, your own hosting account and the release
build inputs from [deploy](../deploy/README.md).

## What is missing

- **Orders on the shared machine.** No deployment module follows Shellnet permanently. On 2026-12-19 a test module
  followed one paid order there, and the network accepted its signed answer. That module used a dummy hosting console,
  so the answer was a refusal and no machine was started. The contract keeps the price of an order that a module
  refuses, and returns only the change.
- **A live seller.** No attested miner sells on Shellnet, so there is no inference to buy. On 2026-12-19 a test deal
  with synthetic miner evidence ran there from the offer to the close: three paid requests, one refused request, and
  the rest of the money returned to the buyer.
- **Mining rewards.** Only the owner of the network's NACKL minter can connect a mining root to it.
- **Test NACKL and USDC.** The ECC minter works, but its ABI file is not published yet.
- **The bridge from the TVM.** It is closed at the moment.

## When something fails

| You see | Reason and action |
|---|---|
| `invalid socket address` | The SDK before 0.7.5 was pointed at a node directly. Use the forwarder. |
| HTTP 404 from `/v2/avm/messages` | You sent to `shellnet.ackinacki.org`. Send to a node. |
| The message stays `queued` | It was sent with `--bm-endpoint`. Send it without that option. |
| The minted SHELL does not arrive | The destination is a deployed market contract, which refuses the minter's message. Mint before the deploy. |
| `NonceReplay` | This key already deployed to this address. Read the account. |
| The account stays `no_code` | Init failed. Repeat the deploy on the local stand to see the status. |
| An account in the table is `absent` | The network was restarted. The contracts must be published again. |

## Update this page

`shellnet/contracts.json` lists the contracts. After a change, or to refresh the status block:

```sh
python3 -I shellnet/status.py --write
```
