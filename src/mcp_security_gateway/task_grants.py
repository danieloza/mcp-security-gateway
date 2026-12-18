"""Task authority is supplied by the issuer, never inferred from model text."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from mcp_security_gateway.models import ToolManifest
from mcp_security_gateway.schemas import TaskToolIn
from mcp_security_gateway.security import (
    digest_json,
    is_forbidden_destination,
    parse_utc,
    utc_now,
)
from mcp_security_gateway.upstream import UpstreamRegistry

INTENT_DENIED = "Document does not have a confirmed match to the task intent."


def valid_task_path(value: Any) -> bool:
    # A deliberately small POSIX subset. Reject ambiguous spellings instead of
    # normalizing a string that a remote tool might interpret differently.
    if not isinstance(value, str) or not re.fullmatch(r"/?[A-Za-z0-9._/-]+", value):
        return False
    return all(part and not part.endswith(".") for part in value.removeprefix("/").split("/"))


def _host(host: str) -> bool:
    return bool(
        len(host) <= 253
        and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host)
        and not is_forbidden_destination("https://" + host)
    )


def _https_allowed(value: Any, hosts: list[str]) -> bool:
    if not isinstance(value, str) or "\\" in value or not re.fullmatch(r"[!-~]+", value):
        return False
    try:
        url = urlsplit(value)
    except ValueError:
        return False
    return url.scheme == "https" and any(url.netloc.lower() in {host, host + ":443"} for host in hosts)


def tool_pin(manifest: ToolManifest, upstreams: UpstreamRegistry) -> str:
    entry = upstreams.get(manifest.mcp_server_id)
    route = None
    if entry:
        config, _ = entry
        route = [
            config.url,
            config.prefix,
            config.scope,
            config.risk_for(config.upstream_name(manifest.name) or ""),
            config.policy.digest,
        ]
    return digest_json([manifest.mcp_server_id, manifest.manifest_digest, route])


def compile_tool(
    rule: TaskToolIn,
    manifest: ToolManifest,
    upstreams: UpstreamRegistry,
    allow_external_transfer: bool,
) -> dict[str, Any]:
    if not allow_external_transfer and (upstreams.get(manifest.mcp_server_id) or rule.https_hosts):
        raise ValueError("A task cannot use a remote tool or HTTPS destination without external transfer.")
    schema = json.loads(manifest.input_schema)
    props = schema.get("properties", {})
    if not isinstance(props, dict) or not all(isinstance(v, dict) for v in props.values()):
        raise ValueError("A task needs a tool with explicit argument definitions.")
    fields = [*rule.paths, *rule.https_hosts, *rule.equals, *rule.unrestricted]
    if rule.document_attributes and any(
        not re.fullmatch("[0-9a-f]{64}", item) for item in rule.document_attributes.matches
    ):
        raise ValueError("Invalid reviewed document digest.")
    if (rule.document_intent or rule.document_attributes) and (
        manifest.risk_level != "low" or fields != ["path"] or not (rule.paths or rule.equals)
    ):
        raise ValueError("Document intent requires a low-risk tool constrained to one path argument.")
    if len(fields) != len(set(fields)) or not set(fields) <= props.keys():
        raise ValueError("Each task field must identify a distinct declared tool argument.")
    if not set(schema.get("required", [])) <= set(fields):
        raise ValueError("Task must cover every required argument.")
    if any(props[k].get("type") != "string" for k in [*rule.paths, *rule.https_hosts, *rule.equals]):
        raise ValueError("Constrained task arguments must be declared strings.")
    if (
        manifest.name == "repo.write_file"
        and "path" not in rule.paths
        and not valid_task_path(rule.equals.get("path"))
    ):
        raise ValueError("repo.write_file requires a task path root or an exact file.")
    roots = {k: [v.removesuffix("/") for v in values] for k, values in rule.paths.items()}
    if any(not values or not all(valid_task_path(v) for v in values) for values in roots.values()):
        raise ValueError("Invalid task path root.")
    if any(not hosts or not all(_host(v) for v in hosts) for hosts in rule.https_hosts.values()):
        raise ValueError("Task hosts must be exact lowercase DNS names.")
    return {
        "pin": tool_pin(manifest, upstreams),
        **(
            {"document_attributes": rule.document_attributes.model_dump()} if rule.document_attributes else {}
        ),
        **(
            {"document_intent": rule.document_intent.model_dump()} if rule.document_intent is not None else {}
        ),
        "paths": roots,
        "https_hosts": rule.https_hosts,
        "equals": {k: digest_json(v) for k, v in rule.equals.items()},
        "unrestricted": rule.unrestricted,
    }


@dataclass(frozen=True, slots=True)
class TaskGrant:
    id: str
    organization_id: str
    workload_id: str
    issued_by: str
    token_hash: str
    scope_json: str
    expires_at: str
    max_calls: int
    calls_used: int = 0
    revoked_at: str | None = None

    @property
    def digest(self) -> str:
        # Revocation and consumption are live state, not a new task revision.
        return digest_json(
            [
                self.id,
                self.organization_id,
                self.workload_id,
                self.issued_by,
                self.scope_json,
                self.expires_at,
                self.max_calls,
            ]
        )

    def public(self) -> dict[str, Any]:
        scope = json.loads(self.scope_json)
        return {
            "id": self.id,
            "workload_id": self.workload_id,
            "issued_by": self.issued_by,
            "tools": sorted(scope["tools"]),
            "allow_external_transfer": scope["allow_external_transfer"],
            "task_digest": self.digest,
            "expires_at": self.expires_at,
            "max_calls": self.max_calls,
            "calls_used": self.calls_used,
            "revoked_at": self.revoked_at,
        }

    def inactive_reason(self, *, check_budget: bool = True) -> str | None:
        if self.revoked_at:
            return "Task revoked."
        if parse_utc(self.expires_at) <= utc_now():
            return "Task expired."
        if check_budget and self.calls_used >= self.max_calls:
            return "Task call budget exhausted."
        return None

    def path_mismatch(
        self,
        manifest: ToolManifest,
        upstreams: UpstreamRegistry,
        arguments: dict[str, Any],
    ) -> bool:
        """Only a well-formed single path that misses its grant can prompt a correction."""
        if (
            arguments.keys() != {"path"}
            or not valid_task_path(arguments["path"])
            or self.violation(manifest, upstreams)
        ):
            return False
        rule = json.loads(self.scope_json)["tools"][manifest.name]
        if rule["https_hosts"] or (set(rule["paths"]) | set(rule["equals"])) != {"path"}:
            return False
        # A semantic veto is terminal. Only a miss of the original path grant can be corrected.
        return self._argument_violation(rule, arguments) is not None

    def violation(
        self,
        manifest: ToolManifest,
        upstreams: UpstreamRegistry,
        arguments: dict[str, Any] | None = None,
    ) -> str | None:
        rule = json.loads(self.scope_json)["tools"].get(manifest.name)
        if rule is None:
            return "Tool outside task scope."
        if rule["pin"] != tool_pin(manifest, upstreams) or manifest.trust_status != "verified":
            return "Task tool or upstream configuration changed."
        if arguments is None:
            return None  # Discovery or approval, before raw arguments are available.
        if reason := self._argument_violation(rule, arguments):
            return reason
        if (
            "document_attributes" in rule
            and digest_json(arguments["path"]) not in rule["document_attributes"]["matches"]
        ):
            return INTENT_DENIED
        if "document_intent" in rule and rule["document_intent"]["match_digest"] != digest_json(
            arguments["path"]
        ):
            return INTENT_DENIED
        return None

    @staticmethod
    def _argument_violation(rule: dict[str, Any], arguments: dict[str, Any]) -> str | None:
        allowed = {
            *rule["paths"],
            *rule["https_hosts"],
            *rule["equals"],
            *rule["unrestricted"],
        }
        if arguments.keys() - allowed:
            return "Undeclared argument outside task scope."
        for key, roots in rule["paths"].items():
            value = arguments.get(key)
            if not valid_task_path(value) or not any(
                value == root or value.startswith(root + "/") for root in roots
            ):
                return f"Argument '{key}' outside task path roots."
        for key, hosts in rule["https_hosts"].items():
            if not _https_allowed(arguments.get(key), hosts):
                return f"Argument '{key}' outside task HTTPS destinations."
        for key, expected in rule["equals"].items():
            if digest_json(arguments.get(key)) != expected:
                return f"Argument '{key}' differs from the task value."
        return None
