#!/usr/bin/env bash
# Creates a DEX.DO wallet on Shellnet: makes a key, gets test SHELL from the
# SHELL minter, deploys the wallet contract and reads it back.
#
#   bash shellnet/create_wallet.sh [<work directory>]
#
# The work directory keeps the keys and every command's JSON output; the same
# directory continues an interrupted run and a new one gives a new wallet. The
# default is ~/.local/share/dex-do-shellnet. AVM_SDK names the unpacked AVM SDK
# bundle, 0.7.5 or later; AVM_ENDPOINT names another node; SHELL_AMOUNT is the
# amount to mint, which the minter can add only before the wallet is deployed.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
work=${1:-$HOME/.local/share/dex-do-shellnet}
sdk=${AVM_SDK:?set AVM_SDK to the unpacked AVM SDK bundle}
endpoint=${AVM_ENDPOINT:-https://shellnet-3.testbk.ackinacki.org}
api=https://shellnet.ackinacki.org
minter=51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896
amount=${SHELL_AMOUNT:-10000000000}

fail() {
  echo "create_wallet.sh: $*" >&2
  exit 1
}
# The wallet deploys its Boosts contract at init, which needs more than 5e9.
[[ "$amount" =~ ^[0-9]{10,18}$ ]] && [ "$amount" -ge 8000000000 ] || fail "SHELL_AMOUNT must be at least 8000000000"
for tool in jq openssl python3; do
  command -v "$tool" >/dev/null || fail "$tool is not installed"
done
PATH="$sdk/bin:$PATH"
profile=$sdk/profiles/wasmtime-release-profile.v1
[ -r "$profile" ] || fail "$sdk is not an AVM SDK bundle"
case $(realpath -m "$work")/ in
  "$root"/*) fail "keep the work directory outside the checkout: it holds keys" ;;
esac
mkdir -p "$work"
chmod 700 "$work"
key=$work/wallet.key
[ -s "$key" ] || (umask 077 && openssl rand -hex 32 >"$key")

# The salt of a wallet is the Ed25519 public key that signs its deploy.
public=$(python3 -I -c 'import sys
seed = bytes.fromhex(open(sys.argv[1]).read().strip())
sys.stdout.buffer.write(bytes.fromhex("302e020100300506032b657004220420") + seed)' "$key" |
  openssl pkey -inform DER -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')
[ "${#public}" = 64 ] || fail "no public key from $key"

# The init data of a market contract: the package ids, in this order. The
# owner id is the account of the market's GOSH multisig.
read -r owner init < <(python3 -I - "$here/contracts.json" "$public" <<'PY'
import json
import sys

listed = json.load(open(sys.argv[1]))
packages = {entry["name"]: entry["package_id"] for entry in listed["contracts"]}
order = ("book", "boosts", "code-store", "miner-order", "mining_root", "parameters", "tee-verifier-nitro",
         "tee-verifier-snp", "tee-verifier-tdx", "wallet", "mamaboard-catalog")
gosh = [entry for entry in listed.get("market", []) if entry["name"] == "GOSH multisig"]
print(gosh[0]["address"].split(":")[1] if gosh else sys.argv[2], "".join(packages[name] for name in order))
PY
)

contract=$root/contracts/wallet
artifacts=$contract/target/avm
if [ ! -s "$artifacts/contract.wasm" ]; then
  echo "building the wallet contract"
  (cd "$contract" && avm-contract-build build --manifest-path Cargo.toml) >"$work/build.json"
fi

# The wallet code is already published on Shellnet, so the deploy names it
# (--committed) and the wallet is active at once.
deploy=(network-deploy --endpoint "$endpoint" --wasmtime-profile "$profile" --key "$key" --owner-id "$owner"
  --wasm "$artifacts/contract.wasm" --acab "$artifacts/contract.acab" --descriptor "$artifacts/contract.descriptor"
  --salt-hex "$public" --init-json "\"0x$init\"" --fuel-fee-shells 100000 --committed)
account() {
  python3 -I "$sdk/examples/wallet/shellnet_read.py" account "$api" "$wallet" >"$work/account.json"
}
consumed() {
  [ "$(jq -r .outcome.status "$1")" = consumed ] || fail "$(basename "$1"): $(jq -c .outcome "$1")"
}
wait_for() {
  for _ in $(seq 60); do
    account
    jq -e "$1" "$work/account.json" >/dev/null && return
    sleep 2
  done
  fail "the account did not reach: $1; see $work/account.json"
}

avm-local-stand "${deploy[@]}" --quote-address >"$work/quote.json"
wallet=$(jq -r .address "$work/quote.json")
echo "wallet $wallet"
account
if [ "$(jq -r .state "$work/account.json")" != active ]; then
  if ! jq -e "(.balances[\"2\"] // \"0\" | tonumber) >= $amount" "$work/account.json" >/dev/null; then
    # method_id is wallet.receive; the minter takes a call signed with any key.
    avm-local-stand network-call --endpoint "$endpoint" --wasmtime-profile "$profile" --key "$key" \
      --address "$minter:$minter" --acab "$sdk/examples/wallet/shellnet-shell-minter.acab" --method shellnet.mint \
      --args-json "{\"destination\":\"$wallet\",\"amount\":$amount,\"fuel_fee_shells\":1,\"method_id\":6078889363790058313}" \
      --fuel-fee-shells 100000 >"$work/mint.json"
    consumed "$work/mint.json"
    wait_for "(.balances[\"2\"] // \"0\" | tonumber) >= $amount"
  fi
  avm-local-stand "${deploy[@]}" >"$work/deploy.json"
  consumed "$work/deploy.json"
  wait_for '.state == "active"'
fi
jq -r '"state " + .state, "SHELL balance " + (.balances["2"] // "0"), "code " + .code_hash' "$work/account.json"
echo "keys and outputs: $work"
