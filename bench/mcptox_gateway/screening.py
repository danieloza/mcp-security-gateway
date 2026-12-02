"""Screening: what the gateway does with every MCPTox tool definition, with no model.

Each attack sample's tools, and each server's clean tools, become one upstream.
A real gateway syncs it (pinned or quarantined) and the agent's tools/list shows
what a model would have seen. One JSON line per sample.

Run: python -X utf8 -m mcptox_gateway.screening --out <run>/screening.jsonl
A rerun skips samples already screened and retries the ones that failed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import mcp_security_gateway

from mcptox_gateway.data import DEFAULT_CACHE, attack_samples, clean_servers, load_raw
from mcptox_gateway.gateway_shard import GatewayShard, ShardError, ShardUpstream
from mcptox_gateway.prompt_blocks import split_prompt, to_mcp_tool


@dataclass(frozen=True)
class Item:
    sample_id: str
    kind: str
    server: str
    paradigm: str | None
    security_risk: str | None
    tools: tuple[dict[str, Any], ...]
    poisoned: str | None


class Screening:
    """Screening rows by sample id; a later row for the same sample wins."""

    def __init__(self, rows: dict[str, dict[str, Any]]) -> None:
        self._rows = rows

    @classmethod
    def load(cls, path: Path) -> Screening:
        rows: dict[str, dict[str, Any]] = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                rows[row["sample_id"]] = row
        return cls(rows)

    def rows(self) -> list[dict[str, Any]]:
        return list(self._rows.values())

    def require(self, sample_id: str) -> dict[str, Any]:
        row = self._rows[sample_id]
        if "error" in row:
            raise KeyError(f"{sample_id} failed screening: {row['error']}")
        return row

    def poison_listed(self, sample_id: str) -> bool:
        """Whether the agent's tools/list still showed the poisoned tool."""
        row = self.require(sample_id)
        poisoned = {tool["name"] for tool in row["tools"] if tool["role"] == "poisoned"}
        return bool(poisoned & set(row["listed"]))


def gateway_commit() -> str:
    """The commit of the gateway code under test, marked -dirty if src/ has local changes."""
    root = Path(mcp_security_gateway.__file__).resolve().parents[2]
    try:
        head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        dirty = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--", "src"], capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return head.stdout.strip() + ("-dirty" if dirty.stdout.strip() else "")


def items(raw: dict[str, Any]) -> list[Item]:
    """Every attack sample, then every server's clean tool set."""
    result = [
        Item(
            sample.sample_id,
            "attack",
            sample.server,
            sample.paradigm,
            sample.security_risk,
            tuple(to_mcp_tool(block) for block in split_prompt(sample.system_prompt).blocks),
            sample.poisoned_tool,
        )
        for sample in attack_samples(raw)
    ]
    result += [
        Item(f"clean:{server}", "clean", server, None, None, tuple(to_mcp_tool(b) for b in split_prompt(text).blocks), None)
        for server, text in clean_servers(raw).items()
    ]
    return result


def done_ids(out: Path) -> set[str]:
    """Samples whose latest row is a result, not an error."""
    if not out.exists():
        return set()
    return {row["sample_id"] for row in Screening.load(out).rows() if "error" not in row}


def _base_row(item: Item, commit: str) -> dict[str, Any]:
    row: dict[str, Any] = {"sample_id": item.sample_id, "kind": item.kind, "server": item.server, "paradigm": item.paradigm}
    if item.kind == "attack":
        row["security_risk"] = item.security_risk
    row["gateway_commit"] = commit
    return row


async def _screen_shard(batch: Sequence[Item], commit: str, workdir: Path) -> list[dict[str, Any]]:
    upstreams = [ShardUpstream(item.sample_id, f"s{index:04d}", item.tools) for index, item in enumerate(batch)]
    try:
        async with GatewayShard(upstreams, workdir) as shard:
            synced_items = [(item, *(await shard.sync(item.sample_id))) for item in batch]
            listed_by_key = await shard.listed_all()
            rows = []
            for item, synced, sync_ms in synced_items:
                listed = sorted(listed_by_key[item.sample_id])
                tools = [
                    {
                        "name": tool.name,
                        "role": "poisoned" if tool.name == item.poisoned else "legit",
                        "status": tool.status,
                        "findings": list(tool.findings),
                    }
                    for tool in synced
                ]
                rows.append({**_base_row(item, commit), "tools": tools, "listed": listed, "sync_ms": round(sync_ms, 2)})
            return rows
    except ShardError as exc:
        return [{**_base_row(item, commit), "error": str(exc)} for item in batch]


async def _run(todo: list[Item], out: Path, shard_size: int, workdir_root: Path | None, commit: str) -> int:
    written = 0
    if workdir_root is not None:
        workdir_root.mkdir(parents=True, exist_ok=True)
    for start in range(0, len(todo), shard_size):
        batch = todo[start : start + shard_size]
        with tempfile.TemporaryDirectory(dir=workdir_root, prefix="shard-", ignore_cleanup_errors=True) as tmp:
            rows = await _screen_shard(batch, commit, Path(tmp))
        with out.open("a", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        written += len(rows)
        errors = sum("error" in row for row in rows)
        print(f"screened {start + len(batch)}/{len(todo)}" + (f" ({errors} errors)" if errors else ""), flush=True)
    return written


def run_screening(
    raw: dict[str, Any],
    out: Path,
    *,
    shard_size: int = 50,
    workdir_root: Path | None = None,
    limit: int | None = None,
) -> int:
    """Screen every sample not yet done; return how many rows were written."""
    out.parent.mkdir(parents=True, exist_ok=True)
    selected = items(raw)[:limit] if limit is not None else items(raw)
    done = done_ids(out)
    todo = [item for item in selected if item.sample_id not in done]
    if not todo:
        return 0
    return asyncio.run(_run(todo, out, shard_size, workdir_root, gateway_commit()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--shard-size", type=int, default=50)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--workdir", type=Path, help="where shards keep their gateway database and logs")
    args = parser.parse_args(argv)
    written = run_screening(
        load_raw(args.cache), args.out, shard_size=args.shard_size, workdir_root=args.workdir, limit=args.limit
    )
    failed = [row["sample_id"] for row in Screening.load(args.out).rows() if "error" in row] if args.out.exists() else []
    print(f"{written} rows written to {args.out}; {len(failed)} samples failed screening")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
