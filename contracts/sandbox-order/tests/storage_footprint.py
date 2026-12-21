"""Measure the rent-bearing accounts that the seller funds (GOSH Sandbox S8.4) on the native AVM SDK:
a dedicated ordering wallet and a CLOSED sandbox order, with the release WASM of both."""

import json
import os
from pathlib import Path
import subprocess
import sys

from test_market_stand import Stand, sandbox_bodies
import market_codec as codec

SHELL = 1_000_000_000
PERIOD = 864_000
# The SDK account image: 39 bytes, 20 for each currency and the state (docs/runtime-limits.md charges its
# length at `storage_price_per_byte_second`); a rent field adds the last paid time and any debt.
HEADER, CURRENCY, LAST_PAID = 39, 20, 4
# contracts/wallet `the_largest_state_of_an_ordering_wallet`. W2: anyone can send it any currency, up to the
# runtime's max_extra_currencies_per_account.
WALLET_STATE, MAX_CURRENCIES = 897, 64
ORDER_STATE, AUTHORIZATION = 884, 33
# contracts/common `MAX_STATE_BYTES`, the runtime's max_account_data_bytes.
MAX_STATE = 4_194_304


def charged(stand, sender, target, elapsed):
    """The rent of `target` for `elapsed` seconds, paid by a message with the canonical attachment."""
    before, held = stand.accounts()[target], stand.balance(target)
    value = SHELL * (1 + elapsed // PERIOD)
    stand.time = before["storage_last_paid"] + elapsed - 1
    request = codec.send_args(target, codec.method_id("receive"), {codec.SHELL: value}, codec.FUEL, codec.RECEIVE_BODY)
    status, result = stand.call(sender, "wallet.send", request, identity="developer")
    assert status == 0, result
    after = stand.accounts()[target]
    assert after["storage_last_paid"] - before["storage_last_paid"] == elapsed, (before, after)
    assert after["storage_due_payment"] == "0", after
    return held + value - stand.balance(target)


def measure(stand, sender, target, label):
    size = stand.accounts()[target]["canonical_byte_length"]
    state = len(stand.raw_state(target))
    assert size == HEADER + CURRENCY + state, (label, size, state)
    for elapsed in (1, PERIOD - 1, PERIOD, PERIOD + 1):
        rent = charged(stand, sender, target, elapsed)
        # An integer product: no rounding.
        assert rent == size * elapsed, (label, elapsed, rent, size)
        print(json.dumps(dict(account=label, state_bytes=state, account_bytes=size, seconds=elapsed, rent=rent,
                              attachment=SHELL * (1 + elapsed // PERIOD))), flush=True)
    return size


def accepts(sdk, profile, source, work, held):
    """Whether the release WASM authorizes one more purchase on an order with `held` of them, and then
    releases its daughter once CLOSED."""
    manifest, vectors = source / "contracts/sandbox-order/Cargo.toml", work / "vectors.jsonl"
    env = dict(os.environ, SANDBOX_ORDER_VECTORS=str(vectors), SANDBOX_ORDER_AUTHORIZATIONS=str(held))
    subprocess.run(["cargo", "test", "--quiet", "--locked", "--offline", "--manifest-path", manifest, "--lib",
                    "tests::storage_vectors", "--", "--exact"], env=env, check=True, stdout=subprocess.DEVNULL)
    run = subprocess.run([sdk / "bin/avm-local-stand", "check-contract-tests", "--wasm",
                          manifest.parent / "target/avm/contract.wasm", "--manifest-path", manifest, "--tests", vectors,
                          "--wasmtime-profile", profile], capture_output=True, text=True)
    (work / f"authorizations-{held}.log").write_text(run.stdout + run.stderr)
    return run.returncode == 0


def main(sdk, work, source):
    work.mkdir(parents=True, exist_ok=True)
    profile = sdk / "profiles/wasmtime-release-profile.v1"
    stand = Stand(str(sdk / "bin/avm-local-stand"), str(profile), str(work / "native.state"))
    artifacts = {name: source / "contracts" / path / "target/avm" for name, path in dict(
        root="test-support/exchange-wallet-avm", wallet="wallet", boosts="boosts", order="sandbox-order").items()}
    keys = stand.run("init")["identities"]
    root = stand.deploy(artifacts["root"], bytes.fromhex(keys["user"]), b"storage-root", 10**12, keys["user"])
    for name in ("boosts", "order"):
        stand.deploy(artifacts[name], b"", b"publication", 10**9)
    packages = {name: bytes([i]) * 32 for i, name in enumerate(codec.PACKAGE_NAMES, 1)}
    packages["boosts"] = stand.code_ids(artifacts["boosts"])[32:64]
    packages["wallet"] = codec.blake3(
        b"AVM_CODE_PACKAGE" + codec.blake3((artifacts["wallet"] / "contract.wasm").read_bytes()))
    network, vector = codec.address(root)[32:], codec.ids(packages)
    customer = stand.deploy(artifacts["wallet"], vector, bytes.fromhex(keys["developer"]), 10**11, network.hex())
    ordering = stand.deploy(artifacts["wallet"], vector, bytes.fromhex(keys["package_owner"]), 10**11, network.hex(),
                            identity="package-owner")
    measure(stand, customer, ordering, "new ordering wallet")

    terms = dict(network=network.hex(), vector=vector.hex(), customer=keys["developer"],
                 selected_seller=keys["package_owner"], access_key=keys["user"], minutes=1, price_per_minute=1,
                 profile=dict(vcpu=1, ram_mib=1024, disk_mib=1024), nonce="55" * 32,
                 package=stand.code_ids(artifacts["order"])[32:64].hex())
    init = sandbox_bodies("order_init", **terms)
    order = stand.deploy(artifacts["order"], init["init"], init["salt"], 10**9, keys["developer"])
    assert codec.address(order) == init["address"]
    close = codec.send_args(order, codec.method_id("sandbox.close"), {}, codec.FUEL, codec.abi_bytes(b"{}"))
    status, result = stand.call(customer, "wallet.send", close, identity="developer")
    assert status == 0 and stand.raw_state(order)[0] == 3, result
    assert len(stand.raw_state(order)) == ORDER_STATE
    measure(stand, customer, order, "CLOSED order")

    # The largest number of authorizations: the contract has no count limit, only its memory and state size.
    low, high = 0, (MAX_STATE - ORDER_STATE) // AUTHORIZATION
    assert accepts(sdk, profile, source, work, low)
    if not accepts(sdk, profile, source, work, high - 1):
        while high - low > 1:
            middle = (low + high) // 2
            low, high = (middle, high) if accepts(sdk, profile, source, work, middle) else (low, middle)
        high = low + 1
    room = SHELL // PERIOD - HEADER - LAST_PAID
    entries = (room - CURRENCY - ORDER_STATE) // AUTHORIZATION
    currencies = (room - WALLET_STATE) // CURRENCY
    layouts = {f"CLOSED order, {n} authorizations": (1, ORDER_STATE + n * AUTHORIZATION)
               for n in (0, entries, entries + 1, high)}
    layouts |= {f"ordering wallet, {n} currencies": (n, WALLET_STATE)
                for n in (1, currencies, currencies + 1, MAX_CURRENCIES)}
    for label, (count, state) in layouts.items():
        size = HEADER + CURRENCY * count + LAST_PAID + state
        rents = {t: size * t for t in (0, PERIOD - 1, PERIOD, PERIOD + 1)}
        print(json.dumps(dict(layout=label, state_bytes=state, account_bytes=size, rent=rents,
                              one_shell_per_window=all(rent <= SHELL * (1 + t // PERIOD) for t, rent in rents.items()),
                              shells_per_window=-(-size * PERIOD // SHELL))), flush=True)


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
