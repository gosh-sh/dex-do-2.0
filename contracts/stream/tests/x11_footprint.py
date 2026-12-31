"""Measure the rent-bearing account produced by release Stream WASM on the native AVM SDK."""

import json
import os
from pathlib import Path
import sys

from test_market_stand import Stand, execution_target, xwallet_codec
import market_codec as codec

DEPLOY = 0


def deploy_stream(stand, root, stream_code, counter, init, trace, *, check_retired=False):
    salt = codec.u(counter, 8)
    root_address = codec.address(root)
    stream_id = codec.account_id(stream_code[32:64], root_address[32:], salt, init)
    destination = codec.address_text(root_address[:32] + stream_id)
    body = codec.envelope(stream_code, root_address[32:], salt, init)
    request = xwallet_codec.send(destination, DEPLOY, codec.FUEL, {codec.SHELL: 200_000_000}, body)

    offset = trace.stat().st_size
    try:
        status, result = stand.call(root, "exchange.send", request, identity="user")
        assert status == 0, result
    except AssertionError as exc:
        # A refusal of a child deploy without a callback can make the stand
        # discard the outer staged effects. The child ACMO below is decisive.
        if not check_retired or "local_pipeline_transition_invalid" not in str(exc):
            raise
    with trace.open("rb") as f:
        f.seek(offset)
        rows = [dict(field.split("=", 1) for field in row.split("\t"))
                for row in f.read().decode().splitlines()]
    executions = [row for row in rows
                  if execution_target(bytes.fromhex(row["input"])) == (destination, DEPLOY)]
    assert len(executions) == 1, (destination, [execution_target(bytes.fromhex(r["input"])) for r in rows])
    execution = executions[0]
    assert execution["vm_status"] == "0", execution["vm_status"]
    output = bytes.fromhex(execution["output"])
    assert output[:4] == b"ACMO"
    return destination, int.from_bytes(output[4:8], "little")


def charge_storage(stand, seller, target, value=1):
    before = stand.accounts()[target]
    stand.time += 60
    request = codec.send_args(target, codec.method_id("receive"), {codec.SHELL: value},
                              codec.FUEL, codec.RECEIVE_BODY)
    status, result = stand.call(seller, "wallet.send", request, identity="package-owner")
    assert status == 0, result
    after = stand.accounts()[target]
    assert after["storage_last_paid"] > before["storage_last_paid"], (before, after)
    assert after["storage_due_payment"] == "0", after
    return after["canonical_byte_length"]


def close_stream(stand, buyer, target):
    request = codec.send_args(target, codec.method_id("stream.close"), {}, codec.FUEL,
                              codec.close_args())
    status, result = stand.call(buyer, "wallet.send", request, identity="developer")
    assert status == 0, result
    return codec.decode_stream(stand.raw_state(target))


def check_native_late_allocation(stand, root, buyer, seller, target, bounds):
    before = len(stand.run("events")["events"])
    value = sum(bounds.values()) + 2 * codec.PAYOUT_FEE + 1_000_000
    request = xwallet_codec.send(target, codec.method_id("receive"), codec.FUEL,
                                 {codec.SHELL: value}, codec.RECEIVE_BODY)
    status, result = stand.call(root, "exchange.send", request, identity="user")
    assert status == 0, result
    assert codec.decode_stream(stand.raw_state(target))["remaining_allocations"] == dict(buyer=0, seller=0)
    events = [codec.decode_event(bytes.fromhex(raw)) for raw in stand.run("events")["events"][before:]]
    actual = [(event["emitter"], event["fields"]["amounts"]) for event in events
              if event["name"] == "tee.received" and event["fields"]["from"] == codec.address(target)]
    expected = [(wallet, codec.u(codec.SHELL, 4) + codec.u(bounds[who], 16))
                for who, wallet in (("buyer", buyer), ("seller", seller))]
    assert sorted(actual) == sorted(expected), (actual, expected)


def test_native_x11_stream_footprint(stand, paths, trace):
    root, buyer, seller = paths["participants"]
    key = paths["keys"]
    endpoint = "https://example.com/" + "a" * (255 - len("https://example.com/"))
    provider = codec.provider_bytes(endpoint)
    assert len(provider) == 255
    # More than the old five-line chat fixture: three tiers plus two distinct
    # categories. The native account must grow by the actual V5 rate bytes.
    lines = codec.rate_lines(dict(rows=[dict(up_to=end, input=1000, cached=500,
                                         write_short=1000, write_long=1000, output=2000)
                                     for end in (1024, 4096, 2**32-1)]))
    lines += [dict(kind=kind, size=0, variant=0, up_to=2**32-1, price=1000) for kind in (5,6)]
    price_list = codec.rates(dict(lines=lines))
    assert len(lines) == 17 and len(price_list) == 289
    funded_bound = 1300 + len(price_list)
    base = b"".join((
        codec.model_hash("x11-footprint"), b"x11-footprint".ljust(128, b"\0"),
        codec.address(buyer), key["user"], key["package_owner"],
        codec.address(seller), key["package_owner"], b"\x31" * 32,
        price_list,
        bytes([len(provider)]), provider, codec.u(1200, 4), codec.u(3600, 4),
        codec.u(50, 4), codec.u(100_000_000, 16), codec.u(100_000_000, 16),
    ))
    assert len(base) == 716 + len(price_list), len(base)
    protected = b"\x61" * 32 + b"\x62" * 32
    covered = (codec.address(root) + codec.address(buyer) + b"\x63" * 32
               + codec.u(50, 4) + codec.u(stand.time + 7200, 8))
    # X11.1's S1 table allows mask 3. Its later prose also contains the older
    # Book-selection baseline proposal (mask 7), which we try independently.
    baseline = bytes.fromhex(stand.run("inspect", account=root)["selected_code_id"])
    maximum = 0
    for mask, suffix in [(0, b""), (1, protected), (2, covered), (3, protected + covered),
                         (7, protected + covered + baseline)]:
        init = base + (bytes([1, mask]) + suffix if mask else b"")
        target, status = deploy_stream(stand, root, paths["code"], mask + 1, init, trace,
                                       check_retired=mask == 7)
        summary = dict(mask=mask, endpoint_bytes=len(provider), init_bytes=len(init), status=status)
        if mask == 7:
            assert len(init) == 986 + len(price_list)
            print(json.dumps(summary), flush=True)
            assert status == 1002, summary
            assert target not in stand.accounts()
            continue
        assert status == 0, summary
        raw = stand.raw_state(target)
        parsed = codec.decode_stream(raw)
        assert parsed["terms"]["seller"]["provider"] == endpoint
        assert bool(parsed["terms"]["protected"]) == bool(mask & 1)
        assert bool(parsed["terms"]["covered"]) == bool(mask & 2)
        assert parsed["remaining_allocations"] is None
        assert codec.stream_terms(raw[1:], state=True) == init
        record = stand.accounts()[target]
        size = record["canonical_byte_length"]
        after_rent = charge_storage(stand, seller, target)
        summary.update(raw_state_bytes=len(raw), canonical_account_bytes=size,
                       canonical_bytes_after_paid_rent=after_rent)
        closing = close_stream(stand, buyer, target)
        assert closing["ends_at"] and not closing["done"]
        stand.time = closing["ends_at"]
        if mask == 3:
            # Rent reduces the actual usable balance below the buyer cap.
            info = stand.accounts()[target]
            remaining = stand.balance(target) - closing["terms"]["deal_money"] // 2
            stand.time = max(stand.time, info["storage_last_paid"] + remaining // info["canonical_byte_length"])
        done = close_stream(stand, buyer, target)
        assert done["done"] and done["remaining_allocations"] is not None
        closed_raw = stand.raw_state(target)
        assert codec.stream_terms(closed_raw[1:], state=True) == init
        closed_size = stand.accounts()[target]["canonical_byte_length"]
        closed_after_rent = charge_storage(stand, seller, target, value=1_000_000)
        assert codec.decode_stream(stand.raw_state(target))["remaining_allocations"] == done["remaining_allocations"]
        summary.update(closed_raw_state_bytes=len(closed_raw), closed_canonical_account_bytes=closed_size,
                       closed_canonical_bytes_after_paid_rent=closed_after_rent)
        if mask == 3:
            bounds = done["remaining_allocations"]
            assert 0 < bounds["buyer"] < done["terms"]["deal_money"]
            assert bounds["seller"] == done["terms"]["handover_backing"]
            check_native_late_allocation(stand, root, buyer, seller, target, bounds)
            summary["late_allocations"] = bounds
        print(json.dumps(summary), flush=True)
        maximum = max(maximum, size, after_rent, closed_size, closed_after_rent)

    # charge_storage has explicitly advanced and persisted storage_last_paid
    # and settled accrued rent for every open and closed case. Their native
    # canonical_byte_length already includes that four-byte timestamp.
    assert maximum <= funded_bound, (
        f"maximum funded X11 footprint {maximum} bytes exceeds dynamic bound {funded_bound}"
    )


if __name__ == "__main__":
    sdk, work, source = map(Path, sys.argv[1:])
    work.mkdir(parents=True, exist_ok=True)
    trace = work / "executions.tsv"
    os.environ["AVM_COMBINED_EXECUTION_PATH"] = str(trace)
    stand = Stand(str(sdk / "bin/avm-local-stand"),
                  str(sdk / "home/current/profiles/wasmtime-release-profile.v1"), str(work / "native.state"))
    stream = source / "contracts/stream/target/avm"
    exchange = source / "contracts/test-support/exchange-wallet-avm/target/avm"
    wallet = source / "contracts/wallet/target/avm"
    boosts = source / "contracts/boosts/target/avm"
    identities = stand.run("init")["identities"]
    keys = {label: bytes.fromhex(value) for label, value in identities.items()}
    root = stand.deploy(exchange, keys["user"], b"x11-root", 10 ** 12, keys["user"].hex())
    assert codec.address(root)[:32] == codec.address(root)[32:]
    stand.deploy(boosts, b"", b"x11-boosts", 10 ** 9)
    packages = {name: bytes([i]) * 32 for i, name in enumerate(codec.PACKAGE_NAMES, 1)}
    packages["boosts"] = stand.code_ids(boosts)[32:64]
    packages["wallet"] = codec.blake3(b"AVM_CODE_PACKAGE" + codec.blake3((wallet / "contract.wasm").read_bytes()))
    root_id = codec.address(root)[32:].hex()
    # Wallet initialization deploys its own Boosts with five SHELL plus native
    # fees. Fund the current lifecycle rather than the old one-SHELL fixture.
    buyer = stand.deploy(wallet, codec.ids(packages), keys["developer"], 8 * 10 ** 9, root_id)
    seller = stand.deploy(wallet, codec.ids(packages), keys["package_owner"], 8 * 10 ** 9, root_id,
                          identity="package-owner")
    stand.deploy(stream, b"", b"x11-publication", 10 ** 9)
    code = stand.code_ids(stream)
    print("release_stream_wasm_blake3", code[64:96].hex(), flush=True)
    test_native_x11_stream_footprint(stand, dict(participants=(root, buyer, seller), keys=keys, code=code), trace)
