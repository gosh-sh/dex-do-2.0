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
**Checked at 2026-12-31 21:25 UTC:** 33 of 33 accounts active, 5 of 5 nodes up.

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
| GOSH multisig | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0` | active | Owns the market; the owner id of every market wallet |
| order contract | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:9d1638a8a078887830065e018a67e7be28ccd8ed73c826d16e9262d50d4e782e` | active | Orders of miners and sandbox hosts |
| book gpt-oss-120b | `9a4c11e46cd4aa4147add8f3cba4685c8ae8b1ea7d0141881a4fc072a9d069c2` | active | Offers and orders of the model gpt-oss-120b |
| code store | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:cf1e62407e88bd4969c0fc18977387952687245bc233c98e9323b45135f0e8fb` | active | Admitted releases of the miner and the deployment module |
| parameters | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:6ba7f896466cd32e6b1be0dfed0ea933c506bc0c860f31ac6b25480ffcf43c5d` | active | Market parameters |
| mining root | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:66dfacc69e0ecbde53ecad752c85e63b8145d0dc6c61424d3c3b48561aa7d5bd` | active | Mining root; not connected to the NACKL minter |
| mamaboard catalog | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:77614102a12030848c1ef7877defe36e5094b1e1d2d5071e66ba0fb8ea362e2f` | active | Mamaboard prices |
| SNP verifier | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:643c2e6d9ffc129af116d230c7131b65843fe9de1dc1d4979d253197533d0dce` | active | Checks AMD SEV-SNP miners |
| TDX verifier | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:b376d17931962b66007a232b2627dbfd08c75880c09ee10b230eaf08fa2bb168` | active | Checks Intel TDX miners |
| Nitro verifier | `e35c11e352484708170d11d06010e9843a43aaddcf3f716a4b5b2702cc9960d0:2e0247b9f8b9dba24b5d756e73870588a3c6ca492464306ebf6ea035529eddc2` | active | Checks the deployment module |

### Published contract code

| Contract | Source | Account | State | Use |
|---|---|---|---|---|
| wallet | [`contracts/wallet`](../contracts/wallet) | `baff78312a1352e71fc47cfd33b10ebecab32c5b5d6e73ee67a7d4e8b5fac188` | active | User wallet; deploys its own Boosts |
| book | [`contracts/book`](../contracts/book) | `676ef687f93bf04cf2bb1035ac544a39c37ef1a7e4c9ad3b81f76418bbbf9520` | active | Offers and orders of one model |
| stream | [`contracts/stream`](../contracts/stream) | `3069a9b991ff93a2bec602a00cc30b98900201fc27d97653ef48f22a39cea972` | active | One deal between a buyer and a seller |
| boosts | [`contracts/boosts`](../contracts/boosts) | `c846d94d0eefbb71ba69a86e468d60b8bde187062e4614b076cc52212f68cea1` | active | Boosts of one wallet |
| miner-order | [`contracts/miner-order`](../contracts/miner-order) | `1690af5a8585250e48925f9b4ad95252d7cba29b4d95b133ec30bfbc0451df4f` | active | Orders of miners and sandbox hosts |
| sandbox-order | [`contracts/sandbox-order`](../contracts/sandbox-order) | `cff5382928ffd19af5143b376440e5f1636bb47c295e5a37f970c38941d238f9` | active | One sandbox rental |
| sandbox-service | [`contracts/sandbox-service`](../contracts/sandbox-service) | `b3ef39d9972147ffafdef53319c54f53c9b07608c267d31892c63c019bd32c09` | active | A seller's sandbox settings |
| tee-verifier-snp | [`contracts/tee-verifier`](../contracts/tee-verifier) | `9a5fd148650ef756d37a73eb5c1d5a44dcead8edef7b5a75e2588b6ed5431bb6` | active | AMD SEV-SNP verifier |
| tee-verifier-tdx | [`contracts/tee-verifier`](../contracts/tee-verifier) | `af4fde51c7ba6eba3dd6f14618750cacc7da496092950f67fb5b60904db27a24` | active | Intel TDX verifier |
| tee-verifier-nitro | [`contracts/tee-verifier`](../contracts/tee-verifier) | `3dccafe829fd73a5f7631bc5b1a28384fa2d4edde3231dd88ae3c5c5b4dbebaf` | active | AWS Nitro verifier |
| code-store | [`contracts/code-store`](../contracts/code-store) | `1cc0cedc688925d9b47eec7fcf0d15096ed2028707a65f17ff03997bc24ca82e` | active | Admitted releases |
| parameters | [`contracts/parameters`](../contracts/parameters) | `331d3ce9cbf69b4f3e774b2b0d38ae6109eabe1871941dc8045456b00aaddd28` | active | Market parameters |
| mining_root | [`contracts/mining_root`](../contracts/mining_root) | `64a148b84b9e7b85afbe46c6b1f838f09234397d3fd19ce4f1b4f599cc05af69` | active | Mining root |
| mining-vote | [`contracts/mining-vote`](../contracts/mining-vote) | `1097f255223014fcfca6d053de4577796eda5ffb85360a1867b40ca916e3afff` | active | Mining votes |
| provider-eligibility | [`contracts/provider-eligibility`](../contracts/provider-eligibility) | `79c21ea814c35a7d0ffd3d28788831f2ca949f6b8fdadf2dfa7ac9c16fb3d0af` | active | Providers that a vote admitted to mining |
| mamaboard-catalog | [`contracts/mamaboard-catalog`](../contracts/mamaboard-catalog) | `27e94a502ae215d5d80492ee0f37010ba718cdafa822ad53855895f4307766df` | active | Mamaboard prices |
| nackl-minter | [`contracts/nackl-minter`](../contracts/nackl-minter) | `2509dfd7e78d974f750a8c18213fe29298ca85fae22d838703350cd75fd4077c` | active | NACKL minter code, ordinary build that cannot mint |
| exchange-wallet-avm | [`contracts/test-support/exchange-wallet-avm`](../contracts/test-support/exchange-wallet-avm) | `31b9dea8b530365e51284dd790bee32f380959ee16678cb44f9911534f2340d1` | active | Custodian wallet of the GOSH multisig |
| exchange-multisig-avm | [`contracts/test-support/exchange-multisig-avm`](../contracts/test-support/exchange-multisig-avm) | `430820d704be41765d579713a1277e363c7417fc25aaffb3117c8a35b2b6ed71` | active | GOSH multisig |

<details><summary>Package, code and WASM ids</summary>

| Contract | Package id | Selected code id | WASM hash |
|---|---|---|---|
| wallet | `472108c2566ed66be1f8906a5afca5c5ceae3252c4e6c5dda56c12c53a880713` | `12391d07fdd11b9967e687a3f5acb29a3861f750ef849d6b6efb8c3c88ee33f0` | `b406e62998879ea3a61d0eaf5bc32a28404d99a92432a1f082ade4154814e9a7` |
| book | `c989bbf42d2b71980d785a5d439f50e4f977c0c9866aa99b7482fee4d1c649a3` | `6a0a104a0e5a57c3be67a007d877553486118c3ecebb401d1db7766ae9704a64` | `6532f1ba16b4242f3581e346905943c6e075dfb69a6df84ed85deb7235a0e646` |
| stream | `5aca92d94fe41ad3fdde3c2119a5b2f84048b1a3a198ad3096fa2128214c954a` | `c5ed6fa68a35a9c4aaea8f7487d0e6b86269f39e8f4969fe60937b32b2641e9f` | `d6556f4d4a864f1005dfad686923018f847b62e90ac5efbe8c67434ddb35db50` |
| boosts | `fbee41d90af0be0dff7d7262aa714942199ec2f7d574718bf9741788f9b92e42` | `ba48602ac883f10ff9fcad471969df9af563a920895c7f895153d5c5865eb03d` | `662a3248b20153a27bac1898e6549c8788a26caf20e08937ee4b3c7682aea75f` |
| miner-order | `c051356f961b3af63fcea9155c0c4652570607b2c24e63214bde3244e69c18b2` | `2c2952809ee0cef78f24875ab30b1017452e383c5dc4907ce5b66fae32401ba7` | `966f0e7a8733aef734a6b82c2d639382a5c0179602e1b9e099d490a8040f2139` |
| sandbox-order | `acadc0e61d818283c1fe77bb465dfd30d6c25073cc2a4daca16ad1e8165fc32e` | `f50114c9d3f897b6c5067c2284eb284b997a4d1a07627e78be63d134dcc1113d` | `503c0b96d3b2dd51044165a245b4be4b3698b587c95bd603a85e968f012b6c0a` |
| sandbox-service | `598b7881a75ae380fda50cc963e33adcda4760c5b374cccac7dac83cf0ea4ab6` | `32230c7a0c19b54257c557a7e2fdf2079d760812f0a256e2ec71f182fec7e998` | `365904cafadcabff5914fe87879380bc3d96ea414a2ccd10d5d4a310efa79aed` |
| tee-verifier-snp | `f86b88fb624d0db4ede814254e6483e4ae1e48d09647c196bc488a75c728de3e` | `ad9c9581c7a2576b5c1134b43338b1594ea1d5e9156cb28cbd9b6fd31fadc561` | `57415612a67a1cbcfd0547fc4e1178614ff0d49e48e4eec58df10e5a5a89555e` |
| tee-verifier-tdx | `a8beab5e5630ce1b1c870f2dcefbc5df227e91a19181afe34a0a71c11cd38eba` | `c47abd49fbbfea267f100b070c6f9f1ae50db719047765bf60f9eec378e4b6b2` | `02d7e78787b1aa95a31808a40c4f7ef272a9c7ebe61f565cd12fb9d5784727f2` |
| tee-verifier-nitro | `24f1c1d2d54f03380db6fc191ec55fcc49978cb4a6b21673f4c4dee0600fdb6c` | `0c0c7b4536247d869ac4671f31ab86e210bc21fe2185801a0f43c3aba8776d47` | `5671bb136ac893ba3bd3ba8499ba945a890fca73404505be76ce0e935ed60dd4` |
| code-store | `f5333c27edc61ab91830aa71afbaf069a969d62cbedcab8d6bbe1baa42c9f4f6` | `e17f035bb8bd8219b94888dfd912f8bc936beafcb3342314bdae599a41e981da` | `09dd0e9aba1b05238c8bada7f9e44dd777041edbd6f9f5804a5e00445e5b93d6` |
| parameters | `95015a71303c248dd4729c065a3da0c80b0cd7c605d9768e9d0d48a98cf889b3` | `6974c453157b76e70cb214f08d84095e917bf37267772139a587660e49aa2818` | `9d3579b433093f827ea1ea630c6f960d27acd33c82b6396f130685f2bad31bc5` |
| mining_root | `7c52811530cab5bfab7f9532aa1cbc4b4859902781bbb8b9a89e16914d95a3a4` | `fdbbf947830555e097645d793fb7ba7c4596d5668817df4996e4d509d0eb48e6` | `0cd0f52f158dd429f3ce1cd1c0371612ff49269d02bc480024d00d11609e128a` |
| mining-vote | `be62496a1c76c6218e5fb23a2b2c01c3c8fd014cf0bd582e3f94530028d8a585` | `d857f0449290693464ea57855cf221cb1934d479d7d8e35352ab2b2a1ce36c62` | `cbd8b61d461415e81b04092b74b2d98a8c51ddb5fe576ca8269b37aaef2db017` |
| provider-eligibility | `0f48c79fc3e0850aa9c97cb6fde5de254bbee286cf9de65210227b197e6bb706` | `8134e9ce03c04bedcfdf684ad55157a8bf884b061d48fc87a163ab297a06903c` | `723acbb34a6900f953e436e3b038f604e5668894df1596bdee5ed5fb30083ab8` |
| mamaboard-catalog | `9dc30d25c6d197c757682f4ceda44ccb24d1503500ddbc7a01a4c3daf2b45dd4` | `53430a3dbff4a94b61d5aaf9f4788d587e09bc4ae8ed1652be893ceb15433f06` | `af1fe4555fea9fa57053d294fec71ee0559a42c6c915ce470776020531bda2eb` |
| nackl-minter | `52f7bcac64859c9c4571203d25ad05ce07a291493b3c4501511e46c943b652ef` | `9c1613424509681b8c8c5b72fd2ce3d98b9fead1a4d049253eb02c206f1daf7c` | `86e95320d01107de98d3e4d9dffd5b1ac5e7ef6d7b44cb8190836016747afbb7` |
| exchange-wallet-avm | `c8d7d99ebe4bb52674fe9119bd43b3712fd731e1f7ff957f7248e719a06bcce9` | `83205e7913ef1e8f484400270c9583142f74382db363ebb3eaecdd273fe1a161` | `6a4a52f66e262395f0a517263256c86b1fb26e388c490e9cd212e1fa4c3f54d0` |
| exchange-multisig-avm | `4ad5ec96c63e0d5a4461eabdf5e125ba2986ce09861ddeff5acb5845b1420c41` | `e0381f81cf437e58b585f01fe8cd5d7aa2d0ba792dcf6f77d665dd9fe203eace` | `fd66f8fee88882a02f759a07a483c30edae108984b452f402a19ddfe3382f19b` |

</details>
<!-- status:end -->

**The test market** is one complete DEX.DO 2.0 market: the GOSH multisig deployed its contracts, and a wallet made on
this page belongs to it. Its TEE verifiers accept only genuine evidence of AMD, Intel and AWS hardware that runs an
admitted release. This market opened on 2026-12-31. Wallets, offers, deals and orders of the market before it do not work in
this one: [create a new wallet](#create-a-wallet) and start with an empty `state` directory.

**Published contract code** lists publication copies. They put the exact code of this repository on the network, so that
your deploy can name that code instead of sending it. They do not form a market together.

## Connect

| Purpose | Address |
|---|---|
| Read an account | `GET https://shellnet.ackinacki.org/v2/account?account_id=<account>&dapp_id=<dapp>` |
| Read blocks, accounts and events | `POST https://shellnet.ackinacki.org/graphql` |
| The same reads when it does not answer | `https://shellnet1.ackinacki.org` |
| Send a message | `POST https://shellnet-N.testbk.ackinacki.org/v2/avm/messages`, N from 0 to 4 |
| Read a message's state | `GET https://shellnet-N.testbk.ackinacki.org/v2/avm/messages/<message hash>` |

An address is `<dapp>:<account>`, two 64-digit hexadecimal ids. An externally deployed contract starts its own DApp,
so both ids are equal; the tables show such an address as one id.

`shellnet.ackinacki.org` does not take AVM messages. Send them to a node; a node that does not produce the block names
the one that does, and the tools below follow it.

### Install the tools

You need Linux x86-64, Python 3.11 or later, a C compiler, `curl`, `jq`, `openssl` and [rustup](https://rustup.rs). Use
the exact AVM SDK in [contracts/avm-sdk.json](../contracts/avm-sdk.json) for all builds and deployments. The SDK determines the contract code hashes.

The seller, rental and buyer programs build the C code of `ring`, `blake3` and `zstd-sys`; on Debian and Ubuntu
`sudo apt install build-essential` installs the compiler. The first build of one of these programs takes about 5 minutes
on 4 cores.

The seller, rental and buyer programs of this page do not use the AVM SDK. They also build and run on Linux arm64, macOS
and Windows, with the [build tools of the buyer SDK](../crates/tee-buyer/README.md#install). There you
[create the wallet](#create-a-wallet-on-another-system) with such a program too. Only building and deploying a contract
needs Linux x86-64, such as WSL 2 or a container.

```sh
git clone https://github.com/gosh-sh/dex-do-2.0.git
cd dex-do-2.0
pin=contracts/avm-sdk.json
tag=$(jq -er .release_tag "$pin")
curl -fLO "https://github.com/gosh-sh/avm-sdk/releases/download/$tag/avm-sdk-linux-x86_64.tar.gz"
echo "$(jq -er .archive_sha256 "$pin")  avm-sdk-linux-x86_64.tar.gz" | sha256sum -c -
export AVM_SDK="$HOME/avm-sdk-$(jq -er .bundle_version "$pin")"
mkdir -p "$AVM_SDK"
tar xzf avm-sdk-linux-x86_64.tar.gz -C "$AVM_SDK" --strip-components=1
export PATH="$AVM_SDK/bin:$PATH"
rustup toolchain install 1.99.1 --target wasm32-unknown-unknown
```

The scripts try the ordered `nodes` in `contracts.json` with the same signed message. Set `AVM_ENDPOINT` to use only that address.

## Create a wallet

A wallet of the market belongs to an **owner account** that you control. The key in your programs signs the daily work, and
the owner can replace it at any time. So you need the owner account once, and then any number of wallets.

Make the owner account with the script of the SDK. It gets 100,000 test SHELL and pays for its own messages. The directory
holds `owner.key`, the key to all your wallets: keep it private and keep a copy.

```sh
export AVM_WASMTIME_PROFILE="$AVM_SDK/profiles/wasmtime-release-profile.v1"
export AVM_SHELLNET_NODE=https://shellnet-0.testbk.ackinacki.org
export OWNER_DIR=~/.local/share/dex-do-shellnet-owner
AVM_SHELLNET_WORK="$OWNER_DIR" bash "$AVM_SDK/examples/wallet/shellnet-quickstart.sh"
export OWNER=$(jq -r .address "$OWNER_DIR/quote.json")
```

Then make a wallet. `NONCE` is 32 bytes in hex and tells the wallets of one owner apart; `WORK` keeps the key and the output of
every command. Keep that directory private and outside the checkout.

```sh
export NONCE=$(printf '%064x' 1) WORK=~/.local/share/dex-do-shellnet
bash shellnet/create_wallet.sh "$OWNER" "$NONCE" fresh "$WORK" --prepare
```

The script makes the key, mints 200,000,000,000 base units of test SHELL (200 SHELL) to the wallet's future address, deploys the
wallet into the test market and writes the call that your owner account has to send to `quote.json`. Send it, then repeat the
command without `--prepare`:

```sh
ARGS=$(python3 -I - "$WORK/quote.json" <<'END'
import json, sys
call = json.load(open(sys.argv[1]))["owner_call"]
print(json.dumps("0x" + (bytes.fromhex(call["destination"].replace(":", "")) + int(call["method_id"]).to_bytes(8, "little")
                         + (3 * 10**9).to_bytes(16, "little") + bytes(2) + bytes.fromhex(call["body_hex"])).hex()))
END
)
avm-local-stand network-call --endpoint "$AVM_SHELLNET_NODE" --wasmtime-profile "$AVM_WASMTIME_PROFILE" \
  --key "$OWNER_DIR/owner.key" --address "$OWNER" --acab "$AVM_SDK/examples/wallet/target/avm/contract.acab" \
  --method wallet.send --args-json "$ARGS" --fuel-fee-shells 1000000000
bash shellnet/create_wallet.sh "$OWNER" "$NONCE" fresh "$WORK"
```

The last command ends without an error when the owner's key is in force. The wallet's address is `address` in
`$WORK/quote.json`. `$WORK/funding-wallet.json` says which owner, nonce and mode made the wallet: the client that rents a
[sandbox](#rent-a-sandbox) needs it, and it holds no secret. Run a command again to continue an interrupted run. For another wallet take another `NONCE` and another
`WORK`; the owner account stays.

The script builds the wallet contract of this checkout. When Shellnet has another wallet code, it stops before it mints.
The program [below](#create-a-wallet-on-another-system) takes the code that Shellnet has, on Linux x86-64 too.

What to know when you deploy a wallet yourself:

- The market, the owner account, the nonce and the mode (`fresh`) together decide the wallet's address.
- The wallet deploys its own Boosts contract at init and sets 28 SHELL aside for it. With the fees of
  its own Init and its start a wallet needs 45 SHELL. Less fails with status 56, `VM_INSUFFICIENT_BALANCE`.
- The init data is the 352 bytes of the eleven package ids, in this order: `book`, `boosts`, `code-store`,
  `miner-order`, `mining_root`, `parameters`, `tee-verifier-nitro`, `tee-verifier-snp`, `tee-verifier-tdx`, `wallet`,
  `mamaboard-catalog`. A market that keeps the mining root of an earlier one adds the four letters `ROOT` and the
  32 bytes of that root's account id: 388 bytes. `packages` in [`network/network.json`](network/network.json) is the
  init data of this market.

### Create a wallet on another system

On Linux arm64, macOS and Windows a program without the AVM SDK does the same:

```sh
cargo run --locked --release -p tee-buyer --example create_wallet_on_network -- \
  shellnet/network shellnet/contracts.json "$OWNER" "$NONCE" fresh KEY_FILE 200000000000
```

[`network`](network) holds the settings of the test market for the client programs. The program makes the key in
`KEY_FILE`, which only you can read, writes `KEY_FILE.funding-wallet.json` for the [sandbox](#rent-a-sandbox) client, mints the SHELL of the last argument in base units, deploys the wallet and prints its
address and the call of the owner account. Send that call from your owner account, then run the same command again: it ends
without an error when the key is in force. The commands of the owner account need Linux x86-64, such as WSL 2 or a container.

Keep 1 SHELL available in the active buyer wallet after the send. Each order carries
2 SHELL for the Stream on top of Init, callback and request money.
The buyer restores a short Stream by ordinary `receive`, including for manual sessions.
Below 1 SHELL after recorded debt, the buyer sends enough to reach 2 SHELL.
An unresolved transfer survives restart. Repeated reads alone trigger no second transfer.

### Funding by role on AVM 1.2

The default mint is 200 SHELL. One SHELL is 1,000,000,000 base units. Opening spends 39 SHELL.
Keep at least 1 SHELL after calls. Restore a wallet below 1 to 2 by ordinary receive.

- Buyer: the default leaves 161. For the live check's chat rates the opening principal is
  96.028472 SHELL. Allow another 2.01 for the Book order and 8 for each ordinary signed call,
  including close. A larger context, different rates or further requests change the quote.
- Seller: allow 350 for verification plus the reply, collateral preparation, tariff and signed
  calls. Each advertised chat slot in the live check locks 90.008472 SHELL. With a paid
  shared miner order and eight slots, mint 2,000 SHELL for that run.
- Miner order: allow 120 at the order contract plus 5 for the wallet call and the hosting
  price. At 0.005 SHELL the default covers one order. A private entry needs its own price.
- Sandbox renter: add the full interval times its price, the native fees (at least 19 SHELL), 2 SHELL for the start
  of the order, 979 base units for each second of its storage, and the wallet calls: 6.9 SHELL each for the reserve and
  the rent and 8.9 for the close. The default covers the example below.

### Get more SHELL

Ask for the whole amount when you create the wallet. The minter cannot add SHELL to a deployed wallet: the wallet takes
incoming SHELL only with a message body, which the minter does not send.

```sh
SHELL_AMOUNT=3000000000000 bash shellnet/create_wallet.sh "$OWNER" "$(printf '%064x' 2)" fresh ~/.local/share/dex-do-shellnet-2 --prepare
```

Use the seller amounts above for the provider and offer you intend to list.

### Coming from the market before 2026-12-31

Nothing of the old market moves to this one: no wallet, offer, deal or miner.

1. Take the programs, `shellnet/network` and `contracts.json` of this release and install the AVM SDK that it names.
2. Make the owner account and a new wallet as described above, with a new key.
3. Give each program an empty `state` directory. Sellers order a miner, register it and make their offers again.

Keep the old keys and files. Never run `update` from the old market to this one: it works only within one market.

### Move a compatible wallet within one market

When the market takes a new version of its contracts, your wallet and its Boosts keep running the old one until you move
them. Take the programs and `contracts.json` of the release that the market uses, stop the program that uses the wallet
and run the command `update` of any of the ready programs with its own settings file:

```sh
./target/release/examples/buy_on_network buyer.json update shellnet/contracts.json
./target/release/examples/sell_on_network seller.json update shellnet/contracts.json
./target/release/examples/rent_on_network renter.json update shellnet/contracts.json
```

It asks the mining root which version the market uses and moves first the wallet and then its Boosts with your own key.
Balances, votes, the machine and open deals stay as they are. A contract that already has that version is left alone and
costs nothing, so you can run it again at any time. A refusal tells its reason. The work of the 1000-block mining epoch in
which the Boosts moves earns no reward.

### Mint to another address

Anyone can call the SHELL minter with any key, for example to fund a contract before its deploy:

```sh
M=51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896
avm-local-stand network-call --endpoint https://shellnet-0.testbk.ackinacki.org \
  --wasmtime-profile "$AVM_SDK/profiles/wasmtime-release-profile.v1" \
  --key ~/.local/share/dex-do-shellnet/wallet.key \
  --address "$M:$M" --acab "$AVM_SDK/examples/wallet/shellnet-shell-minter.acab" --method shellnet.mint \
  --args-json '{"destination":"<dapp>:<account>","amount":10000000000,"fuel_fee_shells":1000000000,"method_id":6078889363790058313}' \
  --fuel-fee-shells 2000000000
```

`"status": "consumed"` in the output means that the network took the message. Read the account to see its effect.

## Buy inference

[Create a wallet](#create-a-wallet) first. Then only Rust, a C compiler and this repository are needed. In the repository root
build the [buyer program](../crates/tee-buyer/README.md#the-ready-program) and write its settings. The first build takes about 5
minutes on 4 cores:

```sh
cargo build --locked --release -p tee-buyer --example buy_on_network
cat > buyer.json <<END
{
  "network_dir": "$PWD/shellnet/network",
  "wallet_address": "$(jq -r .address ~/.local/share/dex-do-shellnet/quote.json)",
  "wallet_key": "$HOME/.local/share/dex-do-shellnet/wallet.key",
  "state": "$HOME/.local/share/dex-do-shellnet/buyer"
}
END
```

Keep `~/.local/share/dex-do-shellnet` private.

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
on this computer with the same `buyer.json`.

## Deploy a contract

Build in the contract's own directory, where its toolchain is pinned. `provider-eligibility` and `tee-verifier` pin none and
need `RUSTUP_TOOLCHAIN=1.99.1` in the environment.

```sh
cd contracts/parameters
avm-contract-build build --manifest-path Cargo.toml
```

The build writes `contract.wasm`, `contract.acab` and `contract.descriptor` to `target/avm`. A build of unchanged code
gives the same WASM hash as the status table, except `mining_root`: Shellnet runs it with the additional feature
`shellnet-hybrid`. The three TEE verifiers share one source, which
`contracts/tee-verifier/tests/runtime/prepare.py` prepares for one platform before the build. Then deploy in three
steps:

```sh
deploy() {
  avm-local-stand network-deploy --endpoint https://shellnet-0.testbk.ackinacki.org \
    --wasmtime-profile "$AVM_SDK/profiles/wasmtime-release-profile.v1" --key dev.key \
    --wasm target/avm/contract.wasm --acab target/avm/contract.acab --descriptor target/avm/contract.descriptor \
    --salt-hex "$SALT" --init-json "\"0x$INIT\"" --fuel-fee-shells 4000000000 "$@"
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
- `INIT` is the contract's init data in hexadecimal, empty for none. The market contracts take the
  init data described above.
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

When another miner replaces yours on the shared machine, `sell_on_network` uses your seller wallet to withdraw the former miner's standing offers before exiting, including on restart with the saved binding, unless the wallet has registered a newer miner. If your miner is gone, `sell_on_network CONFIG withdraw MODEL` takes its offer down with the wallet alone.

One AMD SEV-SNP server serves everyone. A deployment module in an AWS Nitro enclave reads the orders of the test market
and installs the miner on that server.

The module encrypts the address of the machine to the key of your wallet. The script opens it with the Python package
`pyhpke`:

```sh
python3 -m venv target/python
target/python/bin/pip install pyhpke==0.6.3
target/python/bin/python -I shellnet/order_miner.py
```

If an older `order.json` has no nonce, check the last order with `--wait` and move the file aside only after you confirm
delivery. Keep the file while the outcome is unknown.

The script pays from the wallet that `create_wallet.sh` made, waits for the module's answer and prints the address of
the machine:

```text
the order is sent from 35b5...9ba1:35b5...9ba1
order 2 is open; installation starts immediately on a free machine
order 2 is deployed: https://<address>:<port>
```

The default price is 5,000,000 SHELL base units. The signed call also needs at least 120 SHELL for the order contract,
2 SHELL for the wallet and 3 SHELL for delivery and callback fees. Keep the wallet floor and cover storage separately.
A new wallet minted with the default 200 SHELL can place one such order after Init.
Installation takes about three minutes.

- On a free machine the module starts installation immediately. A delivered miner keeps the server for
  **at least 30 minutes after delivery**. Installation time is separate.
- While the machine is occupied, your order stays open and needs no new payment. You can stop the script
  and continue later with `--wait`.
- Until the machine of an order is delivered, its wallet cannot order again. The script then sends nothing and names the
  open order. For another machine take another wallet: `create_wallet.sh` with another nonce and work directory.
- A new deployment replaces what ran on the server, with its keys. Use your miner before the next order is installed,
  and do not keep anything on it that you need later.

What happens on the network:

1. Your wallet sends `miner.order.order` to the order contract with the hosting provider, the release id and the price.
   The script takes the miner release that the network admitted last (`tee.release.admitted` of the code store) and that
   is not retired.
   When the network has retired the release of the script itself (`crates/miner-release`), it orders nothing and asks you
   to update your copy of this repository. The buyer's and the tenant's programs do the same.
2. The order contract emits `deploy.order` with the number of the order.
3. The module installs that release, or its current one when it no longer has the ordered one, and sends its signed answer
   through the Nitro verifier, which emits `deploy.success` with the encrypted address. The port is random at every
   installation. A failed attempt emits only `deploy.result`, and the order stays open.
4. Your wallet emits `tee.machine`. It now accepts the registration of a miner on this server.

Look at the miner with `curl -k https://<address>:<port>/v1/status`. It signs its certificate itself, hence `-k`. The
[seller SDK](../crates/tee-seller-client/README.md) checks the attestation, binds the miner to your key and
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

The seller and rental programs need the inputs of the **admitted Shellnet sandbox release**. They are in this repository,
for the miner release that `contracts.json` names:

| File | What it is |
|---|---|
| [`network/network.json`](network/network.json) | The Block Managers, nodes and settings of the market |
| `network/verifier.wasm`, `network/nitro-verifier.wasm` | The SNP and the Nitro verifier that Shellnet runs |
| [`network/network-release.json`](network/network-release.json) | The canonical network release |
| [`network/miner-policy.json`](network/miner-policy.json) | The verification policy of the miner release |
| [`network/daughter-manifest.json`](network/daughter-manifest.json) | The admitted manifest of the sandbox release |

Make a copy of the directory for each miner that you order, and keep it as long as that miner runs: after a new miner
release the policy names only the new one.

```sh
mkdir -p ~/.local/share/dex-do-shellnet/network
cp shellnet/network/* ~/.local/share/dex-do-shellnet/network/
```

The builds above produce `contract.wasm`, `contract.acab` and `contract.descriptor` in each contract's `target/avm`;
their BLAKE3 hashes are the WASM hashes of the status table.

### Sell a sandbox

Fund the seller for the miner order, registration, service funding and the chosen slots as described in
[Create a wallet](#create-a-wallet). Add the service funding and its signed call to the seller example. Order the sandbox-enabled miner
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
| `state` | Private seller state directory |
| `sandbox.network_release`, `sandbox.service_code` | `network-release.json` of the copy and `contracts/sandbox-service/target/avm` |

`sandbox` is a nested JSON object. Set `SERVICE_FUNDING` to the SHELL base units to fund the service and
`SANDBOX_PRICE` to the minimum SHELL base units per second. Deploy the service once, then leave the seller client
running so it can keep the miner registered. The Shellnet run used `models` to activate the provider credential
and discover models before enabling rentals. Share the seller wallet address and price with the renter.
Your wallet pays the machine of each rental when its order comes. While it cannot, the client says how much SHELL it lacks.

```sh
./target/release/examples/sell_on_network seller.json sandbox-service "${SERVICE_FUNDING:?set service funding}"
./target/release/examples/sell_on_network seller.json models
./target/release/examples/sell_on_network seller.json sandbox 1,256,128 "${SANDBOX_PRICE:?set price per second}" 1
```

### Rent a sandbox

Create a separate wallet as in [Create a wallet](#create-a-wallet), with a new `NONCE` and `WORK`:

```sh
export NONCE=$(printf '%064x' 3) WORK=~/.local/share/dex-do-shellnet-renter
```

`SELLER` is the seller's wallet address. The key of the customer signs the order; it is not the key of the wallet, only
you have it, and the order cannot be continued without it.

```sh
umask 077
export SELLER=DAPP:ACCOUNT
[ -s "$WORK/customer.key" ] || openssl rand -hex 32 > "$WORK/customer.key"
jq -n --arg r "$PWD" --arg w "$WORK" --arg seller "$SELLER" '{
  network_dir: "\($r)/shellnet/network", network_release: "\($r)/shellnet/network/network-release.json",
  daughter_manifests: ["\($r)/shellnet/network/daughter-manifest.json"], order_code: "\($r)/contracts/sandbox-order/target/avm",
  wallet_key: "\($w)/wallet.key", customer_key: "\($w)/customer.key", funding_wallet: "\($w)/funding-wallet.json",
  seller_wallet: $seller, vcpu: 1, ram_mib: 256, disk_mib: 128,
  seconds: 600, price_per_second: 20000, native_fees: 19000000000, state: "\($w)/order"}' > renter.json
```

| Field | Value |
|---|---|
| `network_dir`, `network_release`, `daughter_manifests`, `order_code` | The files of the release in `shellnet/network`, and the order contract that you built |
| `wallet_key`, `funding_wallet` | The key of the wallet that pays, and the file of [Create a wallet](#create-a-wallet) that names the wallet |
| `customer_key` | The key that signs the order, 32 bytes in hex |
| `seller_wallet` | The seller's full wallet address |
| `vcpu`, `ram_mib`, `disk_mib` | JSON integers `1`, `256` and `128` |
| `seconds`, `price_per_second` | The longest rental, and a price at or above the seller's minimum in SHELL base units |
| `native_fees` | The order's own network fees beside the rent, at least `19000000000` (19 SHELL). What is left comes back |
| `state` | Private directory of the order |

```sh
./target/release/examples/rent_on_network renter.json run 'uname -a'
```

The client pays first the reserve of the order and then the rent, waits for delivery, checks attested TLS, runs the command and closes the lease. The rent
counts by the second from the delivery to the close: the client prints what the seller got and what came back. An order that
is not delivered when more than `seconds` have passed since its payment is closed by the client and refunded. After an
interruption, use the same configuration and state to resume the order or close it explicitly:

```sh
./target/release/examples/rent_on_network renter.json close
```

#### Inference from inside the sandbox

A command in the sandbox can buy inference by itself. The sandbox gets a Wallet of its own for that. It belongs to your
wallet, the program prints its address at the start. Take a `MODEL` that a seller offers and the address of its
provider's API, and add `inference` to the configuration:

```sh
export MODEL=llama-3.1-8b-instant PROVIDER=https://api.groq.com/openai/v1
[ -s "$WORK/recovery.key" ] || openssl rand -hex 32 > "$WORK/recovery.key"
jq -cSjn --arg model "$MODEL" --arg provider "$PROVIDER" '{models: [$model], providers: [$provider],
  max_input_price: "1000000000", max_cached_price: "500000000", max_output_price: "4000000000",
  max_tokens_per_request: "1000", max_total_spend: "200000000000",
  receipt_required: false, secure_required: false}' > "$WORK/policy.json"
jq --arg w "$WORK" --arg key "$WORK/recovery.key" '.state = "\($w)/order-inference" | .inference = {policy: "\($w)/policy.json",
  recovery_secret: $key, balance: 120000000000}' renter.json > renter-inference.json
cat > ask.sh <<'ASK'
body='{"model":"MODEL","messages":[{"role":"user","content":"Name three uses of a lighthouse."}],"max_tokens":200}'
coproc nc local:/run/inference/inference.sock
printf 'POST /v1/chat/completions HTTP/1.1\r\nHost: sandbox\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
  "${#body}" "$body" >&"${COPROC[1]}"
while read -r name value <&"${COPROC[0]}" && [ "$name" != $'\r' ]; do
  echo "$name $value"
  [ "${name,,}" != content-length: ] || size=${value%$'\r'}
done
head -c "$size" <&"${COPROC[0]}"
ASK
sed -i "s|\"MODEL\"|\"$MODEL\"|" ask.sh
./target/release/examples/rent_on_network renter-inference.json run "$(cat ask.sh)"
```

| Member of `inference` | Value |
|---|---|
| `policy` | The file of what the sandbox may buy. The program takes only its canonical form, which `jq -cSj` writes: names in alphabetical order, numbers as strings, no spaces, no line end |
| `recovery_secret` | Your own X25519 private key, 32 bytes in hex. Keep it |
| `balance` | The SHELL base units that go into the Wallet of the sandbox after the delivery, from your wallet. Without it nothing goes in and the sandbox buys nothing |

In the policy the prices are SHELL base units per million tokens and `max_total_spend` is what all orders of the sandbox
may take together. `models` and `providers` are in alphabetical order.

In the sandbox the only way to inference is HTTP over the Unix socket `/run/inference/inference.sock`, path
`/v1/chat/completions`. The image has no `curl`; `nc local:` of its shell reaches the socket. Keep its input open until
the answer is there, as `coproc` does: the server ends a request whose sender has closed its side. `${#body}` counts
characters, so a body with other letters than ASCII needs them as `\u` escapes. A request that comes before the
machine has seen its key waits for it. The command starts when the chain shows that the money is in the Wallet.

After the close the program puts the key of your wallet in the place of the machine's, closes the sandbox's deal, waits
until its seller sent the last bill and brings the rest back to your wallet. The Wallet of the sandbox keeps 2 SHELL and what
the network holds for that last call. If anything interrupts this, run `close` or the same `run` again: it goes on from
where it stopped and pays nothing twice. When a call of your wallet is refused, the program ends with the status and
the next start sends the call again. When the Wallet of the sandbox cannot pay the close of its deal, the program names
the address and the missing amount and waits.

## What is missing

- **Mining rewards.** Only the owner of the network's NACKL minter can connect a mining root to it.
- **Test NACKL and USDC.** The ECC minter works, but its ABI file is not published yet.
- **The bridge from the TVM.** It is closed at the moment.

## When something fails

| You see | Reason and action |
|---|---|
| `invalid socket address` | Install the SDK pinned by `contracts/avm-sdk.json` and check its executable is first on PATH. |
| HTTP 404 from `/v2/avm/messages` | You sent to `shellnet.ackinacki.org`. Send to a node. |
| The message stays `queued` | It was sent with `--bm-endpoint`. Send it without that option. |
| A program says `the wallet itself refused this call` | The wallet refused this content and kept the reserve of the external message. The program does not send it again while the wallet's key and registrations stay the same. It forgets this when it restarts, so the reserve of one such message can then be paid once more. |
| The minted SHELL does not arrive | The destination is a deployed market contract, which refuses the minter's message. Mint before the deploy. |
| `NonceReplay` | This key already deployed to this address. Read the account. |
| The account stays `no_code` | Init failed. Repeat the deploy on the local stand to see the status. |
| `order_miner.py` waits for a long time | Another miner may still have the machine for its 30 minutes after delivery. Your order stays open. |
| `order_miner.py` ends with `not_found` | The module does not have the ordered release or provider. The order stays open and keeps its wallet from ordering until a later module serves it; `--wait` shows that. To order now, make a new wallet: `create_wallet.sh` with another work directory. |

## Update this page

`shellnet/contracts.json` lists the contracts. After a change, or to refresh the status block:

```sh
python3 -I shellnet/status.py --write
```
