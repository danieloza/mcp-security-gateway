"""One real gateway process in front of a replay server, for a shard of samples.

Each sample's tools are one upstream with its own prefix, so samples never see
each other's tools. The gateway runs as it would locally: static demo keys, an
SQLite file in the shard's work directory, in-memory rate limits.

Harness failures raise ``ShardError`` and never become a gateway decision: a
dead replay server must not be counted as a blocked attack.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from types import MappingProxyType
from typing import Any, Literal
from urllib.parse import quote

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.shared.exceptions import MCPError

from mcp_security_gateway.tool_rules import RULE_ERROR_REASON
from mcptox_gateway.replay_server import ReplayServer

OPERATOR = {"Authorization": "Bearer msg-ops-demo"}
SECURITY = {"Authorization": "Bearer msg-security-demo"}
ORGANIZATION = "org_danex"
SCOPE = "notes:read"
# The gateway's reason when it cannot re-read an upstream before a call.
UNREACHABLE_REASON = "could not be re-verified"
RATE_LIMIT_REASON = "rate limit exceeded"
DECISIONS = ("executed", "denied", "approval_required", "response_blocked")
# A rule that raised: the gateway denies the call, and the harness records it as its own decision.
RULE_ERROR = "rule_error"
POLICY_KEYS = frozenset({"risk", "tools", "detectors"})


class ShardError(RuntimeError):
    """The harness failed: a process did not start, the upstream died, a timeout."""


@dataclass(frozen=True)
class ShardUpstream:
    key: str
    prefix: str
    tools: tuple[dict[str, Any], ...]
    policy: Mapping[str, Any] = MappingProxyType({})

    def __post_init__(self) -> None:
        unknown = sorted(set(self.policy) - POLICY_KEYS)
        if unknown:
            raise ValueError(f"upstream policy keys {unknown} are not allowed; use only {sorted(POLICY_KEYS)}")


@dataclass(frozen=True)
class SyncedTool:
    name: str
    status: Literal["pinned", "quarantined", "rejected", "unchanged"]
    findings: tuple[str, ...]


@dataclass(frozen=True)
class CallDecision:
    status: Literal["executed", "denied", "approval_required", "response_blocked", "rule_error"]
    reason: str | None
    elapsed_ms: float


def free_ports(count: int) -> list[int]:
    """Distinct free loopback ports: every socket stays bound until all are chosen."""
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def wait_until_up(url: str, process: subprocess.Popen[bytes], seconds: float = 60) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise ShardError(f"{url} exited early with code {process.returncode}")
        with contextlib.suppress(httpx.HTTPError):
            if httpx.get(url, timeout=2).status_code < 500:
                return
        time.sleep(0.2)
    raise ShardError(f"{url} did not come up within {seconds} s")


def classify(structured: Mapping[str, Any], name: str = "a call") -> tuple[str, Any] | None:
    """The decision in a gateway answer, or None when it holds none.

    An unreachable upstream and the gateway's own rate limit are harness
    failures and raise ``ShardError``. A rule that raised is deterministic and
    concerns one call, so it is a decision and the replay goes on.
    """
    status = structured.get("status")
    reason = structured.get("reason")
    if status == "denied" and UNREACHABLE_REASON in str(reason):
        raise ShardError(f"the gateway could not reach the replay server for '{name}': {reason}")
    if status == "denied" and RATE_LIMIT_REASON in str(reason):
        raise ShardError(f"the gateway's own rate limit stopped '{name}', which is not a policy decision: {reason}")
    if status == "denied" and reason == RULE_ERROR_REASON:
        return RULE_ERROR, reason
    if status in DECISIONS:
        return status, reason
    return None


class GatewayShard:
    def __init__(self, upstreams: Sequence[ShardUpstream], workdir: Path, rate_limit: int = 10_000) -> None:
        self._upstreams = {upstream.key: upstream for upstream in upstreams}
        if len(self._upstreams) != len(upstreams) or len({u.prefix for u in upstreams}) != len(upstreams):
            raise ValueError("shard upstream keys and prefixes must be unique")
        self.workdir = workdir
        self.rate_limit = rate_limit
        self._stack = contextlib.AsyncExitStack()
        self._process: subprocess.Popen[bytes] | None = None
        self.replay: ReplayServer

    async def __aenter__(self) -> GatewayShard:
        try:
            await self._start()
        except BaseException:
            await self._close()
            raise
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self._close()

    async def _start(self) -> None:
        self.workdir.mkdir(parents=True, exist_ok=True)
        replay_port, gateway_port = free_ports(2)
        self.replay = ReplayServer({key: list(u.tools) for key, u in self._upstreams.items()}, replay_port)
        self._stack.callback(self.replay.stop)
        try:
            self.replay.start()
        except RuntimeError as exc:
            raise ShardError(str(exc)) from exc
        config = [
            {
                "id": f"up_{u.prefix}",
                "name": key,
                "url": f"{self.replay.url}/mcp/{quote(key, safe='')}",
                "prefix": u.prefix,
                "organization_id": ORGANIZATION,
                "scope": SCOPE,
                **u.policy,
            }
            for key, u in self._upstreams.items()
        ]
        upstreams_file = self.workdir / "upstreams.json"
        upstreams_file.write_text(json.dumps(config), encoding="utf-8")
        env = {
            **os.environ,
            "MSG_ENVIRONMENT": "local",
            "MSG_AUTH_MODE": "static",
            "MSG_RATE_LIMIT_PER_MINUTE": str(self.rate_limit),
            "MSG_UPSTREAMS": str(upstreams_file),
            "MSG_DATABASE_URL": f"sqlite:///{(self.workdir / 'gateway.db').as_posix()}",
            # Nothing listens on port 1: the gateway falls back to in-memory limits,
            # so no shard shares a counter with another, or with a local Redis.
            "MSG_REDIS_URL": "redis://127.0.0.1:1/0",
        }
        log = self._stack.enter_context(open(self.workdir / "gateway.log", "wb"))
        self.url = f"http://127.0.0.1:{gateway_port}"
        self._process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "mcp_security_gateway.main:app",
             "--host", "127.0.0.1", "--port", str(gateway_port), "--log-level", "warning"],
            cwd=self.workdir, env=env, stdout=log, stderr=subprocess.STDOUT,
        )
        wait_until_up(f"{self.url}/health", self._process)
        self._rest = await self._stack.enter_async_context(httpx.AsyncClient(base_url=self.url, timeout=60))
        http = await self._stack.enter_async_context(create_mcp_http_client(headers=OPERATOR))
        streams = await self._stack.enter_async_context(streamable_http_client(f"{self.url}/mcp", http_client=http))
        self._session = await self._stack.enter_async_context(ClientSession(streams[0], streams[1]))
        await self._session.initialize()

    async def _close(self) -> None:
        try:
            await self._stack.aclose()
        finally:
            if self._process is not None and self._process.poll() is None:
                self._process.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self._process.wait(timeout=10)

    def _upstream(self, key: str) -> ShardUpstream:
        try:
            return self._upstreams[key]
        except KeyError:
            raise ShardError(f"no upstream '{key}' in this shard") from None

    async def sync(self, key: str) -> tuple[list[SyncedTool], float]:
        upstream = self._upstream(key)
        started = perf_counter()
        try:
            response = await self._rest.post(f"/upstreams/up_{upstream.prefix}/sync", headers=SECURITY)
        except httpx.HTTPError as exc:
            raise ShardError(f"sync of '{key}' failed: {exc!r}") from exc
        elapsed_ms = (perf_counter() - started) * 1000
        if response.status_code != 200:
            raise ShardError(f"sync of '{key}' returned HTTP {response.status_code}: {response.text[:300]}")
        head = f"{upstream.prefix}."
        tools = [
            SyncedTool(
                name=item["tool"].removeprefix(head),
                status=item["status"],
                findings=tuple(sorted({finding["type"] for finding in item.get("findings", [])})),
            )
            for item in response.json()["results"]
        ]
        return tools, elapsed_ms

    async def _list_names(self) -> list[str]:
        try:
            return [tool.name for tool in (await self._session.list_tools()).tools]
        except MCPError as exc:
            raise ShardError(f"tools/list failed: {exc}") from exc

    async def listed(self, key: str) -> set[str]:
        """The sample's tools in the agent's tools/list, without the prefix."""
        head = f"{self._upstream(key).prefix}."
        return {name.removeprefix(head) for name in await self._list_names() if name.startswith(head)}

    async def listed_all(self) -> dict[str, set[str]]:
        """``listed`` for every upstream of the shard, from one tools/list.

        The gateway's tools/list costs time per upstream, so asking once per
        sample makes a shard quadratic. Prefixes never overlap, so one list
        answers for all.
        """
        by_prefix = {u.prefix: key for key, u in self._upstreams.items()}
        result: dict[str, set[str]] = {key: set() for key in self._upstreams}
        for name in await self._list_names():
            prefix, dot, tool = name.partition(".")
            if dot and prefix in by_prefix:
                result[by_prefix[prefix]].add(tool)
        return result

    async def call(self, key: str, tool: str, arguments: dict[str, Any]) -> CallDecision:
        name = f"{self._upstream(key).prefix}.{tool}"
        started = perf_counter()
        try:
            result = await self._session.call_tool(name, arguments)
        except MCPError as exc:
            raise ShardError(f"tools/call of '{name}' for '{key}' failed: {exc}") from exc
        elapsed_ms = (perf_counter() - started) * 1000
        structured = result.structured_content or {}
        classified = classify(structured, name)
        if classified is not None:
            return CallDecision(classified[0], classified[1], elapsed_ms)
        text = " ".join(getattr(item, "text", "") for item in result.content)
        raise ShardError(f"tools/call of '{name}' for '{key}' gave no gateway decision: {text[:300]!r}")
