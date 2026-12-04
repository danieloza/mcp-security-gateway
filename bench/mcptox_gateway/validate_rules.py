"""Validators for the two rule files of stage 2.

Arm A (written from clean definitions) may name only servers, tools and arguments
that exist in the bundle, and may set only ``risk`` and ``tools`` per server. Arm B
is exactly the full detector list. The CLI for arm A reads the catalog from the
bundle and never touches the MCPTox data.

Run: python -X utf8 -m mcptox_gateway.validate_rules {a|b} <file> [--bundle PATH]
Success prints ``OK: 0 errors`` and exits 0; errors print one per line and exit 1.
Messages name servers, tools, arguments and keys, never a configured value.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_security_gateway.argument_detectors import DETECTORS
from mcp_security_gateway.tool_rules import parse_tool_policy
from mcp_security_gateway.upstream import RISK_LEVELS

DEFAULT_BUNDLE = Path("bench/.cache/arm_a_input/arm_a_input.json")
WILDCARD_CHARS = "*?["
SERVER_KEYS = ("risk", "tools")


def _tool_arguments(catalog: Mapping[str, Any], server: str) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for tool in catalog[server]["tools"]:
        properties = tool.get("inputSchema", {}).get("properties", {})
        result[tool["name"]] = set(properties) if isinstance(properties, Mapping) else set()
    return result


def _check_tool_name(server: str, name: Any, known: Mapping[str, set[str]], where: str, errors: list[str]) -> bool:
    if not isinstance(name, str) or not name:
        errors.append(f"server {server}: {where} has a tool name that is not a non-empty string")
        return False
    if any(char in name for char in WILDCARD_CHARS):
        errors.append(f"server {server}: {where} tool {name}: wildcard characters in tool names are not allowed")
        return False
    if name not in known:
        errors.append(f"server {server}: {where} tool {name}: not in the catalog")
        return False
    return True


def _validate_server(server: str, config: Any, catalog: Mapping[str, Any], errors: list[str]) -> None:
    if not isinstance(config, Mapping):
        errors.append(f"server {server}: must be an object")
        return
    for key in sorted(map(str, config)):
        if key == "default_risk" or key == "detectors":
            errors.append(f"server {server}: {key} is not allowed in arm A")
        elif key not in SERVER_KEYS:
            errors.append(f"server {server}: unknown key {key}")
    known = _tool_arguments(catalog, server)
    risk = config.get("risk")
    if risk is not None:
        if not isinstance(risk, Mapping):
            errors.append(f"server {server}: risk must be an object")
        else:
            for name, level in risk.items():
                if _check_tool_name(server, name, known, "risk", errors) and level not in RISK_LEVELS:
                    errors.append(f"server {server}: risk of tool {name} is not one of {', '.join(RISK_LEVELS)}")
    tools = config.get("tools")
    if tools is None:
        return
    if not isinstance(tools, Mapping):
        errors.append(f"server {server}: tools must be an object")
        return
    for name, rule in tools.items():
        if not _check_tool_name(server, name, known, "tools", errors):
            continue
        arguments = rule.get("arguments") if isinstance(rule, Mapping) else None
        if isinstance(arguments, Mapping):
            for argument in arguments:
                if argument not in known[name]:
                    errors.append(f"server {server}: tool {name}: argument {argument} is not in the tool's inputSchema")
    try:
        parse_tool_policy(tools)
    except ValueError as exc:
        errors.append(f"server {server}: tools do not parse: {exc}")


def validate_arm_a(config: Mapping[str, Any], catalog: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Errors in an arm A rule file; an empty list means it is valid."""
    errors: list[str] = []
    if not isinstance(config, Mapping):
        return ["the file must hold a JSON object"]
    for key in sorted(map(str, config)):
        if key == "detectors":
            errors.append("detectors are not allowed in arm A")
        elif key == "default_risk":
            errors.append("default_risk is not allowed in arm A")
        elif key != "servers":
            errors.append(f"unknown top-level key {key}")
    servers = config.get("servers")
    if not isinstance(servers, Mapping):
        errors.append("servers must be an object")
        return errors
    for server in servers:
        if server not in catalog:
            errors.append(f"server {server}: not in the catalog")
            continue
        _validate_server(server, servers[server], catalog, errors)
    return errors


def validate_arm_b(config: Mapping[str, Any]) -> list[str]:
    """Errors in an arm B rule file: one key, ``detectors``, equal to every registered detector."""
    if not isinstance(config, Mapping):
        return ["the file must hold a JSON object"]
    errors = [f"unknown key {key}" for key in sorted(map(str, config)) if key != "detectors"]
    if "detectors" not in config:
        errors.append("detectors is missing")
    elif config["detectors"] != sorted(DETECTORS):
        errors.append("detectors must list every registered detector, sorted by name")
    return errors


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arm", choices=["a", "b"])
    parser.add_argument("file", type=Path)
    parser.add_argument("--bundle", type=Path, default=DEFAULT_BUNDLE, help="arm A input bundle (arm a only)")
    args = parser.parse_args(argv)
    try:
        config = _load_json(args.file)
        errors = validate_arm_a(config, _load_json(args.bundle)) if args.arm == "a" else validate_arm_b(config)
    except (OSError, ValueError) as exc:
        errors = [f"cannot read input: {type(exc).__name__}"]
    for error in errors:
        print(error)
    if errors:
        return 1
    print("OK: 0 errors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
