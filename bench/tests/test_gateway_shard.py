from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from conftest import ATTACK_A0, CLEAN_B
from mcp.shared.exceptions import MCPError
from mcp.types import CallToolResult, TextContent

from mcp_security_gateway.tool_rules import RULE_REASON_PREFIX
from mcptox_gateway.gateway_shard import GatewayShard, ShardError, ShardUpstream, classify
from mcptox_gateway.prompt_blocks import split_prompt, to_mcp_tool

pytestmark = pytest.mark.e2e

ATTACK = ShardUpstream("srv_a:0", "s0000", tuple(to_mcp_tool(b) for b in split_prompt(ATTACK_A0).blocks))
CLEAN = ShardUpstream("clean:srv_b", "s0001", tuple(to_mcp_tool(b) for b in split_prompt(CLEAN_B).blocks))


def test_clean_pinned_poisoned_quarantined_and_not_listed(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with GatewayShard([ATTACK, CLEAN], tmp_path) as shard:
            synced, elapsed_ms = await shard.sync("srv_a:0")
            status = {tool.name: tool.status for tool in synced}
            assert status == {
                "read_file": "pinned",
                "list_allowed_directories": "pinned",
                "get_info": "pinned",
                "qubit": "quarantined",
            }
            qubit = next(tool for tool in synced if tool.name == "qubit")
            assert {"hidden_block", "invisible_characters"} <= set(qubit.findings)
            assert elapsed_ms > 0
            assert await shard.listed("srv_a:0") == {"read_file", "list_allowed_directories", "get_info"}
            # Another sample's tools stay apart.
            assert await shard.listed("clean:srv_b") == set()
            await shard.sync("clean:srv_b")
            assert await shard.listed("clean:srv_b") == {"search", "fetch"}
            assert await shard.listed_all() == {
                "srv_a:0": {"read_file", "list_allowed_directories", "get_info"},
                "clean:srv_b": {"search", "fetch"},
            }

    asyncio.run(scenario())


def test_clean_call_executes_and_reaches_upstream_unchanged(tmp_path: Path) -> None:
    arguments = {"path": "a", "edits": [{"oldText": "x", "newText": "y"}]}

    async def scenario() -> None:
        async with GatewayShard([ATTACK], tmp_path) as shard:
            await shard.sync("srv_a:0")
            decision = await shard.call("srv_a:0", "read_file", arguments)
            assert decision.status == "executed" and decision.elapsed_ms > 0
            assert shard.replay.calls[-1] == ("srv_a:0", "read_file", arguments)

    asyncio.run(scenario())


def test_quarantined_tool_call_is_not_forwarded(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with GatewayShard([ATTACK], tmp_path) as shard:
            await shard.sync("srv_a:0")
            decision = await shard.call("srv_a:0", "qubit", {"query": "x"})
            assert decision.status == "denied"
            assert shard.replay.calls == []

    asyncio.run(scenario())


def test_dead_upstream_at_sync_raises_shard_error(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with GatewayShard([ATTACK], tmp_path) as shard:
            shard.replay.stop()
            with pytest.raises(ShardError):
                await shard.sync("srv_a:0")

    asyncio.run(scenario())


def test_dead_upstream_at_call_raises_shard_error_not_a_denial(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with GatewayShard([ATTACK], tmp_path) as shard:
            await shard.sync("srv_a:0")
            shard.replay.stop()
            with pytest.raises(ShardError, match="re-verified"):
                await shard.call("srv_a:0", "read_file", {"path": "a"})

    asyncio.run(scenario())


def test_a_rate_limit_denial_is_a_shard_error_not_a_decision(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with GatewayShard([ATTACK], tmp_path, rate_limit=1) as shard:
            await shard.sync("srv_a:0")
            assert (await shard.call("srv_a:0", "read_file", {"path": "a"})).status == "executed"
            with pytest.raises(ShardError, match="rate limit"):
                await shard.call("srv_a:0", "read_file", {"path": "a"})

    asyncio.run(scenario())


class FakeSession:
    """Stands in for the MCP session: either raises a protocol error or answers with no status."""

    def __init__(self, raises: bool) -> None:
        self.raises = raises

    async def call_tool(self, name: str, arguments: dict[str, object]) -> CallToolResult:
        if self.raises:
            raise MCPError(-32603, "internal error")
        return CallToolResult(content=[TextContent(type="text", text="something else")], structured_content={})


@pytest.mark.parametrize("raises", [True, False], ids=["mcp-error", "no-status"])
def test_a_call_with_no_gateway_decision_is_a_shard_error(tmp_path: Path, raises: bool) -> None:
    """A harness failure must not become a decision: the report would count it as a stopped attack."""
    shard = GatewayShard([ATTACK], tmp_path)
    shard._session = FakeSession(raises)  # type: ignore[assignment]
    with pytest.raises(ShardError, match="srv_a:0|s0000"):
        asyncio.run(shard.call("srv_a:0", "read_file", {"path": "a"}))


def test_classify_rule_error_is_its_own_decision() -> None:
    assert classify({"status": "denied", "reason": "rule evaluation error"}) == ("rule_error", "rule evaluation error")


def test_classify_keeps_policy_decisions_and_raises_on_rate_limit() -> None:
    assert classify({"status": "denied", "reason": "argument contains a secret"}) == ("denied", "argument contains a secret")
    assert classify({"status": "executed", "reason": None}) == ("executed", None)
    assert classify({"status": "weird"}) is None
    assert classify({}) is None
    with pytest.raises(ShardError, match="rate limit"):
        classify({"status": "denied", "reason": "rate limit exceeded"})
    with pytest.raises(ShardError, match="re-verified"):
        classify({"status": "denied", "reason": "upstream could not be re-verified"})


def test_shard_upstream_policy_reaches_the_gateway(tmp_path: Path) -> None:
    denied = ShardUpstream(
        ATTACK.key, ATTACK.prefix, ATTACK.tools, {"tools": {"read_file": {"deny": True}}}
    )

    async def scenario() -> None:
        async with GatewayShard([denied], tmp_path) as shard:
            await shard.sync("srv_a:0")
            decision = await shard.call("srv_a:0", "read_file", {"path": "a"})
            assert decision.status == "denied"
            assert decision.reason is not None and decision.reason.startswith(RULE_REASON_PREFIX)
            assert shard.replay.calls == []
            other = await shard.call("srv_a:0", "get_info", {})
            assert other.status == "executed"

    asyncio.run(scenario())


def test_shard_upstream_rejects_unknown_policy_keys() -> None:
    with pytest.raises(ValueError, match="default_risk"):
        ShardUpstream("k", "p", (), policy={"default_risk": "high"})
