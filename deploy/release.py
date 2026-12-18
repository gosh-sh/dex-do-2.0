#!/usr/bin/env python3
"""Create/validate §3's canonical app-compose bytes, without publishing them.

The embedded Compose uses JSON, a YAML subset understood by Docker Compose.
This deliberately small helper accepts only the generated composition schema.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

TOOL = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
IMAGE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}\Z")
SOCKET = "/var/run/dstack.sock:/var/run/dstack.sock"
FIELDS = {
    "manifest_version": "3",
    "name": "tee-miner",
    "runner": "docker-compose",
    "key_provider": "none",
    "requirements": {"ephemeral_data_disk": True},
    "gateway_enabled": False,
    "public_logs": False,
    "public_sysinfo": False,
    "public_tcbinfo": False,
    "allowed_envs": [],
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(raw):
    manifest = json.loads(raw)
    require(isinstance(manifest, dict), "manifest must be an object")
    require(set(manifest) == set(FIELDS) | {"docker_compose_file"}, "unexpected manifest fields")
    for key, value in FIELDS.items():
        require(canonical(manifest[key]) == canonical(value), f"invalid {key}")
    require(raw == canonical(manifest), "manifest is not canonical UTF-8 JSON")
    require(isinstance(manifest["docker_compose_file"], str), "docker_compose_file must be a string")
    compose = json.loads(manifest["docker_compose_file"])
    require(isinstance(compose, dict) and set(compose) == {"services", "volumes"}, "invalid compose fields")
    require(canonical(compose).decode() == manifest["docker_compose_file"], "compose must be canonical JSON (a YAML subset)")
    services, volumes = compose["services"], compose["volumes"]
    require(isinstance(services, dict) and "miner" in services, "missing miner service")
    require(isinstance(volumes, dict), "volumes must be an object")
    miner = services["miner"]
    require(isinstance(miner, dict) and set(miner) == {"image", "command", "ports", "volumes", "restart"}, "invalid miner service fields")
    command = miner["command"]
    require(isinstance(command, list) and 2 <= len(command) <= 16 and len(command) % 2 == 0, "invalid tool command")
    ids = command[1::2]
    require(command[::2] == ["--tool"] * len(ids), "only --tool arguments are supported")
    require(all(isinstance(tool, str) and TOOL.fullmatch(tool) for tool in ids), "invalid tool id")
    # T section 3.4: the tool id `miner` would name the miner's own service.
    require("miner" not in ids, "the tool id miner is reserved")
    require(len(set(ids)) == len(ids), "duplicate tool id")
    require(miner["ports"] == ["80:80", "8700:8700"], "invalid miner ports")
    require(miner["volumes"] == [SOCKET] + [f"tool-{tool}:/run/miner/{tool}" for tool in ids], "invalid miner mounts")
    require(set(services) == {"miner"} | set(ids), "unexpected services")
    require(volumes == {f"tool-{tool}": {} for tool in ids}, "unexpected shared volumes")
    for tool in ids:
        service = services[tool]
        fields = {"image", "volumes", "restart"} | ({"ports", "cap_add"} if tool == "seller" else set())
        require(isinstance(service, dict) and set(service) == fields, "invalid tool service fields")
        if tool == "seller":
            require(service["ports"] == ["8701:8701"], "invalid seller ports")
            # T §4 rule 3: the seller program alone sets the guest clock (market P13).
            require(service["cap_add"] == ["SYS_TIME"], "invalid seller capabilities")
        require(service["volumes"] == [f"tool-{tool}:/run/miner"], "invalid tool mounts")
    for service in services.values():
        require(isinstance(service["image"], str) and IMAGE.fullmatch(service["image"]), "images must be pinned by sha256 digest")
        require(service["restart"] == "no", "restart must be no")
    return hashlib.sha256(raw).hexdigest()


def create(miner_image, tools):
    require(1 <= len(tools) <= 8, "one to eight tools required")
    require("miner" not in tools, "the tool id miner is reserved")
    ids = sorted(tools)
    compose = {
        "services": {
            "miner": {
                "image": miner_image,
                "command": [part for tool in ids for part in ("--tool", tool)],
                "ports": ["80:80", "8700:8700"],
                "volumes": [SOCKET] + [f"tool-{tool}:/run/miner/{tool}" for tool in ids],
                "restart": "no",
            },
            **{tool: {"image": tools[tool], "volumes": [f"tool-{tool}:/run/miner"], "restart": "no",
                     **({"ports": ["8701:8701"], "cap_add": ["SYS_TIME"]} if tool == "seller" else {})}
              for tool in ids},
        },
        "volumes": {f"tool-{tool}": {} for tool in ids},
    }
    raw = canonical({**FIELDS, "docker_compose_file": canonical(compose).decode()})
    validate(raw)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("create")
    make.add_argument("--miner-image", required=True)
    make.add_argument("--tool", action="append", required=True, metavar="ID=IMAGE@sha256:DIGEST")
    make.add_argument("--output", type=Path, required=True)
    check = commands.add_parser("validate")
    check.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "create":
            tools = {}
            for value in args.tool:
                tool, separator, image = value.partition("=")
                require(separator and tool not in tools, "each --tool must have a unique ID=IMAGE")
                tools[tool] = image
            raw = create(args.miner_image, tools)
            args.output.write_bytes(raw)
        else:
            raw = args.manifest.read_bytes()
        print(f"compose_hash={validate(raw)}")
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"release validation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
