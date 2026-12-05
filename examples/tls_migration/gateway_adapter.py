"""MCP gateway adapter and isolated runtime for the lab."""

import gc
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .transport import local_transport

OPERATOR = {"Authorization": "Bearer msg-ops-demo"}
CHECKER = {"Authorization": "Bearer msg-security-demo"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def tool(name, description, properties):
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties,
                            "additionalProperties": False, "required": list(properties)}}


def gateway_client(transport, folder):
    # Use this worktree's gateway even with an editable venv from another checkout.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
    from fastapi.testclient import TestClient
    from mcp_security_gateway.main import create_app
    from mcp_security_gateway.repository import SQLiteRepository
    from mcp_security_gateway.state import InMemoryRateLimitStore
    from mcp_security_gateway.tool_rules import parse_tool_policy
    from mcp_security_gateway.upstream import InMemoryUpstream, UpstreamConfig, UpstreamRegistry

    profiles = {"type": "string", "enum": ["hybrid", "classical_only"]}
    targets = {"type": "string", "enum": ["canary", "primary"]}
    tools = [
        tool("probe_tls", "Measure both client groups on a lab listener.", {"target": targets}),
        tool("test_profile", "Enable the hybrid profile on the canary listener.", {}),
        tool("apply_profile", "Set the primary listener profile.", {"profile": profiles}),
    ]

    def execute(name, args):
        if name == "probe_tls" and set(args) == {"target"} and args["target"] in targets["enum"]:
            result = transport.probe(args["target"])
        elif name == "test_profile" and not args:
            transport.configure("canary", "hybrid")
            result = {"target": "canary", "profile": "hybrid"}
        elif name == "apply_profile" and set(args) == {"profile"} and args["profile"] in profiles["enum"]:
            transport.configure("primary", args["profile"])
            result = {"target": "primary", "profile": args["profile"]}
        else:
            raise ValueError("Unknown tool or invalid lab arguments")
        return {"content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result}

    policy = parse_tool_policy({"apply_profile": {"arguments": {"profile": {"allow": [{"equals": "hybrid"}]}}}})
    config = UpstreamConfig(id="up_tls", name="TLS lab", prefix="tls", url="http://localhost",
                            organization_id="org_danex", scope="notes:read", default_risk="low",
                            risk={"apply_profile": "high"}, policy=policy)
    upstream = InMemoryUpstream(tools, execute)
    registry = UpstreamRegistry({config.id: (config, upstream)})
    repo = SQLiteRepository(f"sqlite:///{folder / 'gateway.db'}")
    return TestClient(create_app(repo, InMemoryRateLimitStore(), upstreams=registry))


class GatewayAdapter:
    def __init__(self, client):
        self._client = client

    def sync(self):
        self._client.post("/upstreams/up_tls/sync", headers=CHECKER).raise_for_status()

    def call(self, name, args, expected=None, meta=None):
        params = {"name": "tls." + name, "arguments": args}
        if meta:
            params["_meta"] = meta
        response = self._client.post("/mcp", headers=OPERATOR,
                                     json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        result = response.raise_for_status().json()["result"]["structuredContent"]
        if expected is not None:
            require(result["status"] == expected, f"{name}: expected {expected}, got {result}")
        return result

    def evidence(self, request_id, execution_count):
        pack = self._client.get(f"/requests/{request_id}/evidence", headers=CHECKER).raise_for_status().json()
        require(pack["chain_valid"] and len(pack["executions"]) == execution_count, "Unexpected gateway evidence")
        return pack

    def verify_operator_cannot_approve(self, approval_id):
        own = self._client.post(f"/approvals/{approval_id}/decision", headers=OPERATOR, json={"decision": "approved"})
        require(own.status_code == 403, f"Expected operator self-approval refusal, got {own.status_code}")

    def decide(self, approval_id, decision):
        self._client.post(f"/approvals/{approval_id}/decision", headers=CHECKER,
                          json={"decision": decision}).raise_for_status()

    def execute_approved(self, name, args, request_id):
        lease = self._client.post(f"/requests/{request_id}/lease", headers=OPERATOR).raise_for_status().json()
        self.call(name, args, "executed",
                  {"gateway/requestId": request_id, "gateway/capabilityLease": lease["capability_lease"]})


@contextmanager
def local_gateway():
    with tempfile.TemporaryDirectory(prefix="tls-migration-") as directory:
        folder = Path(directory)
        # Isolate the default app created by main.py at import as well as the lab app.
        os.environ.update(MSG_ENVIRONMENT="local", MSG_AUTH_MODE="static", MSG_UPSTREAMS="",
                          MSG_DATABASE_URL=f"sqlite:///{folder / 'gateway.db'}",
                          MSG_REDIS_URL="redis://127.0.0.1:1/0", MSG_RATE_LIMIT_PER_MINUTE="60")
        try:
            with local_transport(folder) as transport, gateway_client(transport, folder) as client:
                yield GatewayAdapter(client), transport
        finally:
            # Collect sqlite3 statement/connection cycles before Windows unlinks the database.
            gc.collect()
