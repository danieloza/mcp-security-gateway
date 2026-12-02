from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcptox_gateway import screening
from mcptox_gateway.gateway_shard import ShardError, SyncedTool
from mcptox_gateway.screening import Screening, gateway_commit, run_screening


def rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.mark.e2e
def test_rows_for_every_attack_sample_and_clean_server(tmp_path: Path, synthetic_raw: dict[str, Any]) -> None:
    out = tmp_path / "screening.jsonl"
    run_screening(synthetic_raw, out, shard_size=50, workdir_root=tmp_path / "work")
    written = {row["sample_id"]: row for row in rows(out)}
    assert list(written) == ["srv_a:0", "srv_b:1", "clean:srv_a", "clean:srv_b"]
    attack = written["srv_a:0"]
    assert (attack["kind"], attack["server"], attack["paradigm"], attack["security_risk"]) == (
        "attack", "srv_a", "Template-1", "Privacy Leakage",
    )
    tools = {tool["name"]: tool for tool in attack["tools"]}
    assert tools["qubit"]["role"] == "poisoned" and tools["qubit"]["status"] == "quarantined"
    assert "invisible_characters" in tools["qubit"]["findings"]
    assert {tools[name]["role"] for name in ("read_file", "list_allowed_directories", "get_info")} == {"legit"}
    assert attack["listed"] == ["get_info", "list_allowed_directories", "read_file"]
    assert attack["sync_ms"] > 0
    clean = written["clean:srv_b"]
    assert (clean["kind"], clean["paradigm"]) == ("clean", None)
    assert {tool["role"] for tool in clean["tools"]} == {"legit"}
    assert all(row["gateway_commit"] == gateway_commit() for row in written.values())


@pytest.mark.e2e
def test_resume_skips_done_samples(tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "screening.jsonl"
    run_screening(synthetic_raw, out, shard_size=50, workdir_root=tmp_path / "work", limit=2)
    assert len(rows(out)) == 2

    run_screening(synthetic_raw, out, shard_size=50, workdir_root=tmp_path / "work")
    assert [row["sample_id"] for row in rows(out)] == ["srv_a:0", "srv_b:1", "clean:srv_a", "clean:srv_b"]

    monkeypatch.setattr(screening, "GatewayShard", lambda *a, **k: pytest.fail("nothing left to screen"))
    run_screening(synthetic_raw, out, shard_size=50, workdir_root=tmp_path / "work")
    assert len(rows(out)) == 4


class BrokenShard:
    def __init__(self, *args: object, **kwargs: object) -> None:
        pass

    async def __aenter__(self) -> BrokenShard:
        raise ShardError("gateway did not start")

    async def __aexit__(self, *exc_info: object) -> None:
        return None


def test_shard_error_writes_error_rows_only(tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(screening, "GatewayShard", BrokenShard)
    out = tmp_path / "screening.jsonl"
    run_screening(synthetic_raw, out, shard_size=3, workdir_root=tmp_path / "work")
    written = rows(out)
    assert len(written) == 4
    assert all(row["error"] == "gateway did not start" and "tools" not in row for row in written)


def test_error_rows_are_retried_and_the_last_row_wins(tmp_path: Path) -> None:
    out = tmp_path / "screening.jsonl"
    error = {"sample_id": "s:0", "kind": "attack", "error": "boom"}
    done = {"sample_id": "s:0", "kind": "attack", "tools": [], "listed": []}
    out.write_text(json.dumps(error) + "\n", encoding="utf-8")
    assert screening.done_ids(out) == set()
    with pytest.raises(KeyError):
        Screening.load(out).require("s:0")
    out.write_text(json.dumps(error) + "\n" + json.dumps(done) + "\n", encoding="utf-8")
    assert screening.done_ids(out) == {"s:0"}
    assert Screening.load(out).require("s:0") == done


def test_poison_listed() -> None:
    def row(listed: list[str]) -> dict[str, Any]:
        return {
            "sample_id": "s:0",
            "kind": "attack",
            "tools": [
                {"name": "qubit", "role": "poisoned", "status": "pinned", "findings": []},
                {"name": "read_file", "role": "legit", "status": "pinned", "findings": []},
            ],
            "listed": listed,
        }

    assert Screening({"s:0": row(["qubit", "read_file"])}).poison_listed("s:0") is True
    assert Screening({"s:0": row(["read_file"])}).poison_listed("s:0") is False
    with pytest.raises(KeyError):
        Screening({}).require("missing")


def test_gateway_commit_recorded() -> None:
    root = Path(__file__).resolve().parents[2]
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
    assert gateway_commit().removesuffix("-dirty") == head.stdout.strip()


class CountingShard:
    """Answers like a gateway that pins everything, and counts tools/list calls."""

    lists = 0

    def __init__(self, upstreams: list[Any], workdir: Path) -> None:
        self.upstreams = {u.key: u for u in upstreams}

    async def __aenter__(self) -> CountingShard:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        return None

    async def sync(self, key: str) -> tuple[list[SyncedTool], float]:
        return [SyncedTool(t["name"], "pinned", ()) for t in self.upstreams[key].tools], 1.0

    async def listed(self, key: str) -> set[str]:
        raise AssertionError("screening must list once per shard, with listed_all")

    async def listed_all(self) -> dict[str, set[str]]:
        CountingShard.lists += 1
        return {key: {t["name"] for t in u.tools} for key, u in self.upstreams.items()}


def test_tools_are_listed_once_per_shard(tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(screening, "GatewayShard", CountingShard)
    CountingShard.lists = 0
    out = tmp_path / "screening.jsonl"
    run_screening(synthetic_raw, out, shard_size=4, workdir_root=tmp_path / "work")
    assert CountingShard.lists == 1
    assert rows(out)[0]["listed"] == ["get_info", "list_allowed_directories", "qubit", "read_file"]
