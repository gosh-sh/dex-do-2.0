# DEX.DO 2.0 on Shellnet

Shellnet is the public Acki Nacki test network. This page shows what DEX.DO 2.0 runs there now and how to use it.
Everything on Shellnet is a test and its SHELL is free.

| I want to | State | Where |
|---|---|---|
| Get test SHELL and create a wallet in the test market | Works | [Create a wallet](#create-a-wallet) |
| Deploy my own copy of a market contract | Works | [Deploy a contract](#deploy-a-contract) |
| Read accounts and events | Works | [Read the network](#read-the-network) |
| Run the miner, the seller and the buyer | Works on your computer | [Run the miner locally](#run-the-miner-locally) |
| Order a miner on the shared TEE machine | Works, a delivered miner keeps the machine for at least 30 minutes | [Order a miner](#order-a-miner-on-the-shared-machine) |
| Talk to a model of a seller | Works | [Buy inference](#buy-inference) |
| Rent a sandbox from that miner | One shared sandbox server | [Sandboxes](#sandboxes) |

## Current status

Run `python3 -I shellnet/status.py` for the status at this moment. The block below is its last saved output.

<!-- status:begin -->
**Checked at 2026-12-29 15:40 UTC:** 32 of 32 accounts active, 3 of 5 nodes up. Book proof verified.

### Nodes

| Node | State |
|---|---|
| `https://shellnet-0.testbk.ackinacki.org` | up |
| `https://shellnet-1.testbk.ackinacki.org` | up |
| `https://shellnet-2.testbk.ackinacki.org` | no answer (HTTP 502) |
| `https://shellnet-3.testbk.ackinacki.org` | no answer (HTTP 502) |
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
| GOSH multisig | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0` | active | Owns the market; the owner id of every market wallet |
| order contract | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:9a02de2d3068f955c8ee3e91836b60ea844a8c9b64dd3563665f873b52450d16` | active | Orders of miners and sandbox hosts |
| book gpt-oss-120b | `c9e7aed7f3221197c66e53f8ca35ea12d96e910c60b961d076d4395974afa0ef` | active | Offers and orders of the model gpt-oss-120b |
| code store | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:e3340cab0d5aa52b3315cbb14ba01979e3fb0af500df9582f23c3ece54013813` | active | Admitted releases of the miner and the deployment module |
| parameters | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:1ef353609c85b52a913d7ea9165e029bfb9e7a1050e1fb6aeec2c02397b5ce0c` | active | Market parameters |
| mining root | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:66dfacc69e0ecbde53ecad752c85e63b8145d0dc6c61424d3c3b48561aa7d5bd` | active | Mining root; not connected to the NACKL minter |
| mamaboard catalog | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:d9c6d924775c17889cf9df65441d6e7bd6afd14515e8a59f6cb45c6333f03440` | active | Mamaboard prices |
| SNP verifier | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:adc41cff2891cc1f4badc368e845df21de4eea64284f8e1b76709d54346b4d1f` | active | Checks AMD SEV-SNP miners |
| TDX verifier | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:b3a63d410e70f122fdb8648bcfe9058315aa9a9c32f06914d51a4065c9666fd4` | active | Checks Intel TDX miners |
| Nitro verifier | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:90b8f51f662e255f599309e49a0dfe8f35df725902f3c54cce9573b8ebb4ae80` | active | Checks the deployment module |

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
| tee-verifier-snp | [`contracts/tee-verifier`](../contracts/tee-verifier) | `fbea4e60bdc1d6ce3709b6a0e779b31007ccf70ee7d70001372864de7958e662` | active | AMD SEV-SNP verifier |
| tee-verifier-tdx | [`contracts/tee-verifier`](../contracts/tee-verifier) | `f4c8bab6c0e8bb39af436aaa63d16cacfb6d07d897e3feaf7e47cf0f4a6de470` | active | Intel TDX verifier |
| tee-verifier-nitro | [`contracts/tee-verifier`](../contracts/tee-verifier) | `7036090723a3ed36669a5ef2a589b3fb4fdc0b7c0dedf407c99469212680069d` | active | AWS Nitro verifier |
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
| tee-verifier-snp | `b1326cf3cd8f03e463cf0c9e81ee0fc36de5e5e8fd6425548c81f5e0cbf48b75` | `c4f58fc5922ac1ef88b77e8112352d8e43b7c0e4ba1a271db9b2186d333568ab` | `79c6df891004509f0c548ba8fb6ab8ac2dd77cbce692dff21d0334cc772895d9` |
| tee-verifier-tdx | `ef21f61be57fbb25fe128cd1b2f9744d850145fb3deca7c06fef271a326f589d` | `3a2324bea27859e9c2fa0f97867193584c977b2b4765e1a2315d649aaab82c62` | `2bd8b77a1c1a17285e8edd736119a0e711202121ab11ff37acff5e6f1ca8b784` |
| tee-verifier-nitro | `70038b09ef057364facddc190ceba70c166d37f21eb12d2d605850fdbc2bc921` | `c5610858738d17e00e05deb9f002b4cb15ca9c279df3e4841e97f45f39b53b5c` | `c7ab79c7b88aecf74d453274616340615928088a104eca69aad652b94d209dc1` |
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
this page belongs to it. Its TEE verifiers accept only genuine evidence of AMD, Intel and AWS hardware that runs an
admitted release. Until 2026-12-19 this page listed another market with test verifiers. Wallets of that market do not
work in this one: create a new wallet.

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

You need Linux x86-64, Python 3.11 or later, a C compiler, `curl`, `jq`, `openssl` and [rustup](https://rustup.rs). Use
AVM SDK 0.7.5 or later: earlier versions cannot send to the HTTPS nodes.

The seller, rental and buyer programs build the C code of `ring`, `blake3` and `zstd-sys`; on Debian and Ubuntu
`sudo apt install build-essential` installs the compiler. The first build of one of these programs takes about 5 minutes
on 4 cores.

```sh
git clone https://github.com/gosh-sh/dex-do-2.0.git
cd dex-do-2.0
curl -fLO https://github.com/gosh-sh/avm-sdk/releases/download/avm-dev-7df503c0d9af-sdk-9e56dad96f38/avm-sdk-linux-x86_64.tar.gz
echo "e1be1de223e43bd817167f8ec350fef639ca3b9e8438d7c74aadafdbfddb5c30  avm-sdk-linux-x86_64.tar.gz" | sha256sum -c -
export AVM_SDK="$HOME/avm-sdk-0.7.5"
mkdir -p "$AVM_SDK"
tar xzf avm-sdk-linux-x86_64.tar.gz -C "$AVM_SDK" --strip-components=1
export PATH="$AVM_SDK/bin:$PATH"
rustup toolchain install 1.99.1 --target wasm32-unknown-unknown
```

The scripts send to `https://shellnet-3.testbk.ackinacki.org`. To use another node, set `AVM_ENDPOINT` to its address.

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
avm-local-stand network-call --endpoint https://shellnet-3.testbk.ackinacki.org \
  --wasmtime-profile "$AVM_SDK/profiles/wasmtime-release-profile.v1" \
  --key ~/.local/share/dex-do-shellnet/wallet.key \
  --address "$M:$M" --acab "$AVM_SDK/examples/wallet/shellnet-shell-minter.acab" --method shellnet.mint \
  --args-json '{"destination":"<dapp>:<account>","amount":10000000000,"fuel_fee_shells":1,"method_id":6078889363790058313}' \
  --fuel-fee-shells 100000
```

`"status": "consumed"` in the output means that the network took the message. Read the account to see its effect.

## Buy inference

[Install the tools](#install-the-tools) and [create a wallet](#create-a-wallet). Then, in the same terminal and in the
repository root, build the [buyer program](../crates/tee-buyer/README.md#the-ready-program) and write its settings. The
first build takes about 5 minutes on 4 cores:

```sh
cargo build --locked --release -p tee-buyer --example buy_on_network
cat > buyer.json <<END
{
  "network_dir": "$PWD/shellnet/network",
  "wallet_key": "$HOME/.local/share/dex-do-shellnet/wallet.key",
  "state": "$HOME/.local/share/dex-do-shellnet/buyer",
  "key_dir": "/dev/shm/dex-do-buyer"
}
END
```

List the offers of a model and talk to it. `chat` answers each line that you type, with at most 512 tokens each; with a
text at its end it answers only that text:

```sh
MODEL=z-ai/glm-5.3
./target/release/examples/buy_on_network buyer.json offers "$MODEL"
./target/release/examples/buy_on_network buyer.json chat "$MODEL" 512
./target/release/examples/buy_on_network buyer.json chat "$MODEL" 512 'Hello'
./target/release/examples/buy_on_network buyer.json close "$MODEL"
```

All prompts, also those after a restart, use one deal, which stays open until it was unused for a while or you close it.
`chat` tells what your wallet puts into the deal, `close` what came back and what was spent. `close` takes about 20
minutes and prints how long it still waits. For your other programs, [`chat-api`](../clients/README.md) offers chat APIs
on this computer with the same `buyer.json`. In a new terminal, set `AVM_SDK` again.

[`network`](network) holds the settings of the test market for programs: `network.json`, and the ACAB of the wallet and
the WASM module, ACAB and descriptor of the book that run on Shellnet. A test compares them with
[`contracts.json`](contracts.json). The other files there belong to the current miner release and serve its
[sellers and renters](#sandboxes).

## Deploy a contract

Build in the contract's own directory, where its toolchain is pinned. `miner-order` and `mining_root` need
`RUSTUP_TOOLCHAIN=1.99.1` in the environment.

```sh
cd contracts/parameters
avm-contract-build build --manifest-path Cargo.toml
```

The build writes `contract.wasm`, `contract.acab` and `contract.descriptor` to `target/avm`. A build of unchanged code
gives the same WASM hash as the status table. The three TEE verifiers share one source, which
`contracts/tee-verifier/tests/runtime/prepare.py` prepares for one platform before the build. Then deploy in three
steps:

```sh
deploy() {
  avm-local-stand network-deploy --endpoint https://shellnet-3.testbk.ackinacki.org \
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

## Order a miner on the shared machine

When another miner replaces yours on the shared machine, `sell_on_network` uses your seller wallet to withdraw the former miner's standing offers before exiting, including on restart with the saved binding, unless the wallet has registered a newer miner.

One AMD SEV-SNP server serves everyone. A deployment module in an AWS Nitro enclave reads the orders of the test market
and installs the miner on that server. The module runs generation 26 with hosting number 18.

- Miner release: `40bc8988f12a7c635f4eb51ef3ad3f2d5a06c0a8b8fc89089d66c11fc0c36d91`
- Sandbox release: `8b0067f7242e4644557ec1ebf7f9ff6b03ee5667a78788127b13d657f64886fa`

```sh
python3 -I shellnet/order_miner.py
```

The script pays from the wallet that `create_wallet.sh` made, waits for the module's answer and prints the address of
the machine:

```text
the order is sent from 35b5...9ba1:35b5...9ba1
order 2 is open; the module starts at most one deployment every 30 minutes
order 2 is deployed: https://<address>:8700
```

An order costs 5,000,000 SHELL base units; a new wallet holds enough for hundreds of them. The installation takes about
three minutes.

- The module starts **at most one deployment every 30 minutes** on this server. A delivered miner keeps the server for
  **at least 30 minutes after its delivery**; its installation does not count.
- An order that arrives earlier stays open. It is not refused and needs no new payment. The module installs it once the
  30 minutes have passed. You can stop the script and continue later with `--wait`.
- A new deployment replaces what ran on the server, with its keys. Use your miner before the next order is installed,
  and do not keep anything on it that you need later.

What happens on the network:

1. Your wallet sends `miner.order.order` to the order contract with the hosting provider, the release id and the price.
   `shellnet/contracts.json` holds the release id of the miner.
2. The order contract emits `deploy.order` with the number of the order.
3. The module installs the release and sends its signed answer through the Nitro verifier, which emits
   `deploy.success` with the address. A failed attempt emits only `deploy.result`, and the order stays open.
4. Your wallet emits `tee.machine`. It now accepts the registration of a miner on this server.

Look at the miner with `curl -k https://<address>:8700/v1/status`. Its certificate comes from a test authority, hence
`-k`. The [seller SDK](../crates/tee-seller-client/README.md) checks the attestation, binds the miner to your key and
publishes offers. Bind the miner at once: the first key that binds it owns it until the next deployment. The SDK refuses
a miner that somebody else has bound.

To see why a configured model has no offer, read the reason next to its exact ID:

```sh
curl -ksSf "https://MINER:8700/v1/status" | python3 -I shellnet/status.py --miner-status -
```

The order contract is described in [its README](../contracts/miner-order/README.md) and the machine images in
[deploy](../deploy/README.md). To deploy on your own machine instead, you need a server with AMD SEV-SNP, your own
hosting account and the release build inputs from [deploy](../deploy/README.md).

## Sandboxes

A miner sells isolated Linux environments on a second AMD SEV-SNP server. Shellnet has one sandbox server and runs one
sandbox at a time, with **1 vCPU, 256 MiB RAM and 128 MiB disk**. The server moves on to the next order 30 minutes after
it began to install the current sandbox, even if that sandbox is still in use. The installation takes part of these
30 minutes. Save work before that turnover. Order the sandbox through the rental client. The miner orders the host from
the deployment module, checks its evidence and delivers it to the buyer.

### Build the clients and contract artifacts

From the repository root, after [installing the tools](#install-the-tools):

```sh
cargo build --locked --release -p tee-seller-client --example sell_on_network
cargo build --locked --release -p sandbox-client --example rent_on_network
cargo build --locked --release -p tee-buyer --example buy_on_network
(cd contracts/sandbox-service && avm-contract-build build --manifest-path Cargo.toml)
(cd contracts/sandbox-order && avm-contract-build build --manifest-path Cargo.toml)
```

The seller and rental programs need the inputs of the **admitted Shellnet sandbox release**. They are in this
repository, for the miner release that `contracts.json` names:

| File | What it is |
|---|---|
| [`network/network.json`](network/network.json), `wallet.acab`, `book.*` | The market settings and contract files |
| `network/verifier.wasm`, `network/nitro-verifier.wasm` | The SNP and the Nitro verifier that Shellnet runs |
| [`network/network-release.json`](network/network-release.json) | The canonical network release |
| [`network/miner-policy.json`](network/miner-policy.json) | The verification policy of the miner release |
| [`network/daughter-manifest.json`](network/daughter-manifest.json) | The admitted manifest of the sandbox release |
| [`test-ca.der`](../crates/tee-miner/test-ca/test-ca.der) | The test CA that signs the sandbox's TLS certificate |

Both programs also want two files of the AVM SDK in the network directory, so make a copy of it for them:

```sh
mkdir -p ~/.local/share/dex-do-shellnet/network
cp shellnet/network/* ~/.local/share/dex-do-shellnet/network/
cp "$AVM_SDK/bin/avm-local-stand" ~/.local/share/dex-do-shellnet/network/
cp "$AVM_SDK/profiles/wasmtime-release-profile.v1" ~/.local/share/dex-do-shellnet/network/wasmtime-profile
```

After a new miner release, run `git pull` and make the copy again before your next order. A miner that already runs keeps
the copy that you made for its order: the new policy names only the new release.

The builds above produce `contract.wasm`, `contract.acab` and `contract.descriptor` in each contract's `target/avm`;
their BLAKE3 hashes are the WASM hashes of the status table. Shellnet's SNP verifier accepts Milan firmware
28 and later, as this source does, but its code was built with other memory settings, so a verifier built from this source
has a different hash.

### Sell a sandbox

Create and fund a seller wallet as described in [Create a wallet](#create-a-wallet). Order the sandbox-enabled miner
release through [Order a miner on the shared machine](#order-a-miner-on-the-shared-machine) and keep the order number
printed by the script. Use the same seller wallet for the order and for the service.

Create `seller.json` with the following fields. Relative filenames are resolved from the directory in which you run
the client. Keep the key and credential files private.

| Field | Value |
|---|---|
| `network_dir`, `policy` | The copy of the network directory and `miner-policy.json` in it |
| `wallet`, `wallet_key` | Seller wallet address as `<dapp>:<account>` and path to its signing key |
| `owner_key` | Path to the seller-controlled Ed25519 key used to bind and control the miner |
| `order`, `verifier_snp` | Miner order number as a JSON integer, and the test market SNP verifier's full address from this page |
| `endpoint`, `api_key` | Provider API base URL and path to its credential file, both required by the seller example |
| `state`, `key_dir` | Private seller state directory and a private directory on a memory-only filesystem such as `/dev/shm` |
| `sandbox.network_release`, `sandbox.service_code` | `network-release.json` of the copy and `contracts/sandbox-service/target/avm` |

`sandbox` is a nested JSON object. Set `SERVICE_FUNDING` to the SHELL base units to fund the service and
`SANDBOX_PRICE` to the minimum SHELL base units per minute. Deploy the service once, then leave the seller client
running so it can keep the miner registered. The Shellnet run used `models` to activate the provider credential
and discover models before enabling rentals. Share the seller wallet address and price with the renter.

```sh
./target/release/examples/sell_on_network seller.json sandbox-service "${SERVICE_FUNDING:?set service funding}"
./target/release/examples/sell_on_network seller.json models
./target/release/examples/sell_on_network seller.json sandbox 1,256,128 "${SANDBOX_PRICE:?set price per minute}" 1
```

### Rent a sandbox

Create and fund a separate buyer wallet. Write `renter.json` with these fields:

| Field | Value |
|---|---|
| `network_dir`, `network_release`, `order_code` | The copy of the network directory, `network-release.json` in it and `contracts/sandbox-order/target/avm` |
| `daughter_manifests`, `daughter_tls_roots` | JSON arrays with the paths of `daughter-manifest.json` and `test-ca.der` |
| `wallet_key`, `seller_wallet` | Path to the funded buyer wallet's key and the seller's full wallet address |
| `vcpu`, `ram_mib`, `disk_mib` | JSON integers `1`, `256` and `128` |
| `minutes`, `price_per_minute`, `native_fees` | Requested rental duration, price at or above the seller's minimum and the order's separate native fee funding, all JSON integers. The Shellnet run used `10`, `1000000` and `1000000000`, respectively. |
| `state`, `key_dir` | Private order state directory and a private directory on a memory-only filesystem such as `/dev/shm` |

```sh
./target/release/examples/rent_on_network renter.json run 'uname -a'
```

The client funds the order, waits for delivery, checks attested TLS, runs the command and closes the lease. After an
interruption, use the same configuration and state to resume the order or close it explicitly:

```sh
./target/release/examples/rent_on_network renter.json close
```

## What is missing

- **Mining rewards.** Only the owner of the network's NACKL minter can connect a mining root to it.
- **Test NACKL and USDC.** The ECC minter works, but its ABI file is not published yet.
- **The bridge from the TVM.** It is closed at the moment.

## When something fails

| You see | Reason and action |
|---|---|
| `invalid socket address` | The SDK is older than 0.7.5. Install the current one. |
| HTTP 404 from `/v2/avm/messages` | You sent to `shellnet.ackinacki.org`. Send to a node. |
| The message stays `queued` | It was sent with `--bm-endpoint`. Send it without that option. |
| The minted SHELL does not arrive | The destination is a deployed market contract, which refuses the minter's message. Mint before the deploy. |
| `NonceReplay` | This key already deployed to this address. Read the account. |
| The account stays `no_code` | Init failed. Repeat the deploy on the local stand to see the status. |
| `the order is refused with the status 1802` | Your copy names an earlier miner release, which can no longer be ordered. The price came back. Run `git pull` and order again. |
| `order_miner.py` waits for a long time | Another order was installed less than 30 minutes ago. Your order stays open. |

## Update this page

`shellnet/contracts.json` lists the contracts and the miner release. After a change, or to refresh the status block:

```sh
python3 -I shellnet/status.py --write
```
