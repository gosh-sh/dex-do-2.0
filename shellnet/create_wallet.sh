#!/usr/bin/env bash
# bash shellnet/create_wallet.sh OWNER NONCE fresh|migrate WORK_DIR
# Supply the full owner address and a 32-byte deployment nonce in hex.
# Run again after the owner sends the printed internal call.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
owner=${1:?supply owner DApp:account}
nonce=${2:?supply 32-byte deployment nonce in hex}
mode=${3:?choose fresh or migrate}
work=${4:?supply a Wallet work directory}
sdk=${AVM_SDK:?set AVM_SDK to the unpacked AVM SDK bundle}
minter=51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896
amount=${SHELL_AMOUNT:-200000000000}

fail() {
  echo "create_wallet.sh: $*" >&2
  exit 1
}
# `NetworkChain::wallet_init_funding`: the fuel, the delivery and the fee of the wallet's Init (15e9), the wallet's
# start (2e9) and the deploy of its Boosts contract (`WALLET_BOOSTS_FUNDING`, 28e9).
least=45000000000
[[ "$amount" =~ ^[0-9]{10,18}$ ]] && [ "$amount" -ge "$least" ] || fail "SHELL_AMOUNT must be at least $least"
for tool in curl jq openssl python3; do
  command -v "$tool" >/dev/null || fail "$tool is not installed"
done
if [[ -n ${AVM_ENDPOINT:-} ]]; then
  nodes=("$AVM_ENDPOINT")
else
  readarray -t nodes < <(jq -r '.nodes[]' "$here/contracts.json")
fi
endpoint=${nodes[0]}
readarray -t servers < <(jq -r '.block_managers[]' "$here/contracts.json")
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

contract=$root/contracts/wallet
artifacts=$contract/target/avm
if [ ! -s "$artifacts/contract.wasm" ]; then
  echo "building the wallet contract"
  (cd "$contract" && avm-contract-build build --manifest-path Cargo.toml) >"$work/build.json"
fi

# The native client selects the version inside the Wallet package of this market.
sender=$here/shellnet_wallet
if [[ ! -x $sender ]]; then
  (cd "$root" && cargo build --locked --release -p tee-seller --example shellnet_wallet --target-dir "$work/target")
  sender=$work/target/release/examples/shellnet_wallet
fi
deploy=(network-deploy --endpoint "$endpoint" "$key" "$here/network" "$here/contracts.json" "$artifacts" "$owner" "$nonce" "$mode")
# A request without an answer (HTTP 429 or 5xx, a broken connection, a cut body)
# tells nothing and goes again until the network answers.
waits=0
quiet() {
  waits=$((waits + 1))
  [ "$waits" != 5 ] || echo "the network gives no answer since about $(date -u +%FT%TZ), waiting for it" >&2
  sleep "$waits"
}
# The account at the first Block Manager that answers and whose newest block is
# not before the time $since: an older state does not show what did not run (W1).
since=$(date +%s)
account() {
  local server
  while true; do
    for server in "${servers[@]}"; do
      curl -fsS -H "Content-Type: application/json" -d "$newest" "$server/graphql" 2>/dev/null |
        jq -e --argjson since "$since" "$reached" >/dev/null 2>&1 || continue
      if python3 -I "$sdk/examples/wallet/shellnet_read.py" account "$server" "$wallet" \
        >"$work/account.json" 2>"$work/account.error" && jq -e .state "$work/account.json" >/dev/null 2>&1; then
        waits=0
        return
      fi
      [ -s "$work/account.json" ] || grep -qE "$no_answer" "$work/account.error" || fail "$(tail -n 1 "$work/account.error")"
    done
    quiet
  done
}
newest='{"query":"{ blockchain { blocks(last: 1) { edges { node { gen_utime } } } } }"}'
reached='(.data.blockchain.blocks.edges[0].node.gen_utime | tonumber) >= $since'
no_answer="HTTP (429|5[0-9][0-9])|URLError|urlopen error|timed out|Timeout|Connection|Disconnected|IncompleteRead"
no_answer+="|BadStatusLine|SSL|JSONDecodeError"
# Sends one message until its outcome is known. The node has a queued message and
# is asked for its status; any other one goes again as it is, and runs at most
# once. Fails for a message that can no longer run. If it may have run before,
# the caller's read of the account shows that; else the caller signs a new one.
submit() {
  local answer=$1 node="" hash="" unknown="" state index=0 created
  created=$(date +%s)
  if [[ $2 == network-call ]]; then
    created=$((${!#} / 1000))
  fi
  shift
  while true; do
    if (( $(date +%s) >= created + 300 )); then
      [[ -z "$unknown$hash" ]] || since=$((created + 301))
      return 1
    fi
    if [ -n "$hash" ]; then
      avm-local-stand network-status --endpoint "$node" --message-hash "$hash" >"$answer" || true
    else
      if [[ $1 == network-deploy ]]; then
        "$sender" "$1" --endpoint "${nodes[index]}" "${@:4}" --created-at "$created" >"$answer" 2>"$answer.error" || true
      else
        avm-local-stand "$1" --endpoint "${nodes[index]}" --created-at "$created" "${@:4}" >"$answer" 2>"$answer.error" || true
      fi
    fi
    state=$(jq -r '.outcome | (.http_status // 0) as $code | if .status == "consumed" then "consumed"
      elif .status == "queued" or (.status == "failed" and .message_hash and ($code == 429 or $code >= 500)) then "queued"
      elif .status == "refused" and $code == 429 then "limited"
      elif (.status | IN("refused", "failed")) and .error and $code != 404 and $code != 408 and $code < 500 then "refused"
      else "unknown" end' "$answer" 2>/dev/null) || state=""
    case $state in
      consumed) break ;;
      limited) ;;
      queued)
        node=$(jq -r '.outcome.url | split("/v2/")[0]' "$answer")
        hash=$(jq -r .outcome.message_hash "$answer")
        ;;
      refused)
        if [ -n "$unknown" ]; then
          since=$((created + 301))
          return 1
        fi
        ! jq -e '.outcome.error.message == "MessageExpired"' "$answer" >/dev/null || return 1
        fail "$(basename "$answer"): $(jq -c .outcome "$answer")"
        ;;
      *)
        # A failed GET names the exact producer and signed message. The POST succeeded.
        if [[ -z "$hash" && $(<"$answer.error") =~ GET\ (https?://[^/[:space:]]+)/v2/avm/messages/([[:xdigit:]]{64}): ]]; then
          node=${BASH_REMATCH[1]} hash=${BASH_REMATCH[2]}
        fi
        if [ -n "$hash" ] || ! grep -qE '^POST .*: (Connection refused|failed to lookup address|Network is unreachable)' "$answer.error"; then
          unknown=1
        fi
        ;;
    esac
    if [[ -z "$hash" ]]; then
      index=$(((index + 1) % ${#nodes[@]}))
      (( index == 0 )) || continue
    fi
    quiet
  done
  waits=0
}
# Waits until the account shows the effect of an accepted message.
wait_for() {
  local said="" polls=0
  while account && ! jq -e "$1" "$work/account.json" >/dev/null; do
    [ -n "$said" ] || echo "waiting until the account shows: $1" >&2
    said=1
    polls=$((polls + 1))
    # One that is behind does not hold it up.
    servers=("${servers[@]:1}" "${servers[0]}")
    sleep "$polls"
  done
}

quote=$("$sender" "${deploy[@]}" --quote-address)
# The deploy only names its code, so another code than Shellnet's must stop the script before the mint.
jq -e --slurpfile listed "$here/contracts.json" \
  '($listed[0].contracts[] | select(.name == "wallet")) as $entry |
   ($entry.code_hash == null or .code_hash == $entry.code_hash) and
   ($entry.descriptor_hash == null or .descriptor_hash == $entry.descriptor_hash) and
   .selected_code_id == $entry.selected_code_id and .package_id == $entry.package_id' <<<"$quote" >/dev/null ||
  fail "Shellnet has another wallet code than this checkout builds; nothing is sent. Make the wallet with the program of
'Create a wallet on another system' in shellnet/README.md, which takes the code that Shellnet has"
printf '%s\n' "$quote" >"$work/quote.json"
wallet=$(jq -r .address "$work/quote.json")
if [[ -f $work/wallet.address && $(<"$work/wallet.address") != "$wallet" ]]; then
  fail "another Wallet already uses this work directory"
fi
printf '%s\n' "$wallet" >"$work/wallet.address"
# The identity of this wallet as `rent_on_network` reads it: canonical JSON, sorted and without a line end.
jq -cj --arg nonce "${nonce,,}" --arg mode "$mode" --arg owner "${owner,,}" \
  '{deployment_nonce: $nonce, migrate_boosts: ($mode == "migrate"), owner: ($owner | gsub(":"; "")), wallet_id: .wallet_id}' \
  "$work/quote.json" >"$work/funding-wallet.json"
echo "wallet $wallet"
echo "Init requires $(jq -r .funding "$work/quote.json") SHELL base units"
account
if [ "$(jq -r .state "$work/account.json")" != active ]; then
  enough="(.balances[\"2\"] // \"0\" | tonumber) >= $amount"
  if ! jq -e "$enough" "$work/account.json" >/dev/null; then
    # method_id is wallet.receive; the minter takes a call signed with any key.
    until submit "$work/mint.json" network-call --endpoint "$endpoint" --wasmtime-profile "$profile" --key "$key" \
      --address "$minter:$minter" --acab "$sdk/examples/wallet/shellnet-shell-minter.acab" --method shellnet.mint \
      --args-json "{\"destination\":\"$wallet\",\"amount\":$amount,\"fuel_fee_shells\":1000000000,\"method_id\":6078889363790058313}" \
      --fuel-fee-shells 2000000000 --nonce "$(date +%s%3N)"; do
      account
      ! jq -e "$enough" "$work/account.json" >/dev/null || break
    done
    wait_for "$enough"
  fi
  until submit "$work/deploy.json" "${deploy[@]}"; do
    account
    [ "$(jq -r .state "$work/account.json")" != active ] || break
  done
  wait_for '.state == "active"'
fi
jq -r '"state " + .state, "SHELL balance " + (.balances["2"] // "0"), "code " + .code_hash' "$work/account.json"
echo "keys and outputs: $work"
echo "Send this internal call from the owner, then repeat this command to verify:"
jq .owner_call "$work/quote.json"
if [[ ${5:-} != --prepare ]]; then
  "$sender" "${deploy[@]}" --verify
fi
