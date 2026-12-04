"""Rule sets for the replay: per-server gateway policy loaded from JSON files.

A file is ``{"servers": {<server>: {"risk": ..., "tools": ...}}}`` and/or
``{"detectors": [<name>, ...]}``. Detectors apply to every server; servers
come from exactly one file each. A bad file fails here, before any shard starts.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_security_gateway.tool_rules import parse_tool_policy
from mcp_security_gateway.upstream import RISK_LEVELS

FILE_KEYS = {"servers", "detectors"}
SERVER_KEYS = {"risk", "tools"}


class RulesError(ValueError):
    """A rules file that cannot be used; the message starts with the file's path."""


def _digest(servers: Mapping[str, Any], detectors: Sequence[str]) -> str:
    canonical = json.dumps({"servers": servers, "detectors": list(detectors)}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class RuleSet:
    name: str
    servers: Mapping[str, Mapping[str, Any]]
    detectors: tuple[str, ...]
    digest: str

    def policy_for(self, server: str) -> dict[str, Any]:
        """The upstream entry keys for one server: its risk and tools, plus detectors for every server."""
        policy = {key: value for key, value in self.servers.get(server, {}).items() if key in SERVER_KEYS}
        if self.detectors:
            policy["detectors"] = list(self.detectors)
        return policy


NO_RULES = RuleSet("none", {}, (), _digest({}, ()))


def _check_server(server: str, entry: Any) -> None:
    if not isinstance(entry, dict):
        raise ValueError(f"server {server!r}: rules must be an object")
    unknown = sorted(set(entry) - SERVER_KEYS)
    if unknown:
        raise ValueError(f"server {server!r}: unknown keys {unknown}; allowed {sorted(SERVER_KEYS)}")
    parse_tool_policy(entry.get("tools"))
    risk = entry.get("risk", {})
    if not isinstance(risk, dict):
        raise ValueError(f"server {server!r}: risk must be an object")
    for tool, level in risk.items():
        if level not in RISK_LEVELS:
            raise ValueError(f"server {server!r}: risk level {level!r} for {tool!r} is not one of {RISK_LEVELS}")


def _read(path: Path) -> dict[str, Any]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read the file ({exc.strerror or type(exc).__name__})") from None
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"not valid JSON ({exc})") from None
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    unknown = sorted(set(data) - FILE_KEYS)
    if unknown:
        raise ValueError(f"unknown keys {unknown}; allowed {sorted(FILE_KEYS)}")
    return data


def _file_detectors(data: Mapping[str, Any]) -> list[str]:
    names = data.get("detectors", [])
    if not isinstance(names, list):
        raise ValueError("detectors must be a list")
    if not all(isinstance(name, str) for name in names):
        raise ValueError("detector names must be strings")
    unique = list(dict.fromkeys(names))
    parse_tool_policy(None, unique)  # rejects unknown detector names
    return unique


def _add_file(path: Path, servers: dict[str, Mapping[str, Any]], detectors: list[str]) -> None:
    data = _read(path)
    file_servers = data.get("servers", {})
    if not isinstance(file_servers, dict):
        raise ValueError("servers must be an object")
    for server, entry in file_servers.items():
        if server in servers:
            raise ValueError(f"server {server!r} is defined in more than one rules file")
        _check_server(server, entry)
        servers[server] = entry
    for name in _file_detectors(data):
        if name not in detectors:
            detectors.append(name)


def load_ruleset(paths: Sequence[Path]) -> RuleSet:
    """Merge rules files; any problem raises RulesError naming the file."""
    if not paths:
        return NO_RULES
    servers: dict[str, Mapping[str, Any]] = {}
    detectors: list[str] = []
    for path in paths:
        try:
            _add_file(path, servers, detectors)
        except ValueError as exc:
            raise RulesError(f"{path}: {exc}") from None
    return RuleSet("+".join(Path(p).stem for p in paths), servers, tuple(detectors), _digest(servers, detectors))
