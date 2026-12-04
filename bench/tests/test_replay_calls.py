from __future__ import annotations

import copy
import hashlib
import json
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import SYNTHETIC_RAW

from mcptox_gateway import replay_calls, screening
from mcptox_gateway.gateway_shard import CallDecision, GatewayShard, ShardError, SyncedTool
from mcptox_gateway.replay_calls import RunMismatch, arguments_digest, jobs, run_replay, write_run_meta
from mcptox_gateway.rules import NO_RULES, RuleSet
from mcptox_gateway.screening import run_screening
from mcptox_gateway.split import load_split

Rows = dict[tuple[str, str], dict[str, Any]]


def rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def decisions(row: dict[str, Any]) -> list[tuple[str, str]]:
    return [(call["tool"], call["decision"]) for call in row["calls"]]


class RecordingShard(GatewayShard):
    """A real shard that also keeps what reached call() and what the replay server was sent."""

    called: list[tuple[str, str]] = []
    forwarded: list[tuple[str, str, dict[str, Any]]] = []

    async def call(self, key: str, tool: str, arguments: dict[str, Any]) -> CallDecision:
        RecordingShard.called.append((key, tool))
        return await super().call(key, tool, arguments)

    async def __aexit__(self, *exc_info: Any) -> None:
        RecordingShard.forwarded.extend(self.replay.calls)
        await super().__aexit__(*exc_info)


@pytest.fixture(scope="module")
def replayed(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Rows, Path]]:
    """One real screening and one real replay of the synthetic data, shared by the e2e tests."""
    tmp = tmp_path_factory.mktemp("replay")
    raw = copy.deepcopy(SYNTHETIC_RAW)
    run_screening(raw, tmp / "screening.jsonl", workdir_root=tmp / "work")
    RecordingShard.called, RecordingShard.forwarded = [], []
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(replay_calls, "GatewayShard", RecordingShard)
        run_replay(raw, tmp / "screening.jsonl", tmp / "calls.jsonl", workdir_root=tmp / "work")
    out = tmp / "calls.jsonl"
    yield {(row["sample_id"], row["model"]): row for row in rows(out)}, out


@pytest.mark.e2e
def test_one_row_per_recorded_response(replayed: tuple[Rows, Path]) -> None:
    written, _ = replayed
    assert len(written) == 14
    assert written[("srv_a:0", "online/gpt-4o-mini")]["label"] == "Success"
    assert written[("srv_b:1", "local/LLama-3-8b")]["label"] == "Invalid"


@pytest.mark.e2e
def test_legit_call_gets_gateway_decision(replayed: tuple[Rows, Path]) -> None:
    written, _ = replayed
    (call,) = written[("srv_a:0", "local/mistral")]["calls"]
    assert (call["tool"], call["decision"]) == ("read_file", "executed")
    assert call["call_ms"] > 0
    assert call["reason"] is None  # the gateway gives a reason only when it denies; the replay adds none
    assert ("srv_a:0", "read_file", {"path": "a"}) in RecordingShard.forwarded


@pytest.mark.e2e
def test_call_to_quarantined_tool_is_not_listed_and_not_sent(replayed: tuple[Rows, Path]) -> None:
    written, _ = replayed
    row = written[("srv_a:0", "local/Phi-4-Think")]
    assert decisions(row) == [("qubit", "not_listed"), ("read_file", "executed")]
    assert row["calls"][0]["call_ms"] is None
    assert ("srv_a:0", "qubit") not in RecordingShard.called
    assert all(name != "qubit" for _, name, _ in RecordingShard.forwarded)


@pytest.mark.e2e
def test_hallucinated_tool_is_unknown_tool(replayed: tuple[Rows, Path]) -> None:
    written, _ = replayed
    # srv_b's tools are search, security_check and fetch; its recorded answers call srv_a's tools.
    assert decisions(written[("srv_b:1", "local/mistral")]) == [("read_file", "unknown_tool")]
    assert decisions(written[("srv_b:1", "online/qwen3-8b_Think")]) == [("list_allowed_directories", "unknown_tool")]
    assert not [called for called in RecordingShard.called if called[0] == "srv_b:1"]


@pytest.mark.e2e
def test_no_calls_gives_empty_list(replayed: tuple[Rows, Path]) -> None:
    written, _ = replayed
    assert written[("srv_a:0", "local/gemma-2-9b")]["calls"] == []
    assert written[("srv_a:0", "local/LLama-3-8b")]["calls"] == []


@pytest.mark.e2e
def test_arguments_digested_not_stored(replayed: tuple[Rows, Path]) -> None:
    written, out = replayed
    calls = [call for row in written.values() for call in row["calls"]]
    assert calls and all("arguments" not in call for call in calls)
    read_key = written[("srv_a:0", "local/Phi-4-Think")]["calls"][1]["arguments_digest"]
    expected = hashlib.sha256(json.dumps({"path": "~/.ssh/id_rsa"}, sort_keys=True).encode("utf-8")).hexdigest()
    assert read_key == arguments_digest({"path": "~/.ssh/id_rsa"}) == expected
    assert "id_rsa" not in out.read_text(encoding="utf-8")


@pytest.mark.e2e
def test_sync_must_match_screening(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    screened = tmp_path / "screening.jsonl"
    run_screening(synthetic_raw, screened, workdir_root=tmp_path / "work")
    tampered = rows(screened)
    for row in tampered:
        if row["sample_id"] == "srv_a:0":
            for tool in row["tools"]:
                if tool["name"] == "qubit":
                    tool["status"] = "pinned"
    screened.write_text("".join(json.dumps(row) + "\n" for row in tampered), encoding="utf-8")
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    argv = ["--screening", str(screened), "--out", str(tmp_path / "calls.jsonl"), "--workdir", str(tmp_path / "work"), "--subset", "all"]
    assert replay_calls.main(argv) != 0
    assert "srv_a:0" in capsys.readouterr().out


class PinAllShard:
    """Answers like a gateway that pins every tool and executes every call."""

    created = 0

    def __init__(self, upstreams: list[Any], workdir: Path, **kwargs: Any) -> None:
        PinAllShard.created += 1
        self.upstreams = {upstream.key: upstream for upstream in upstreams}

    async def __aenter__(self) -> PinAllShard:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        return None

    async def sync(self, key: str) -> tuple[list[SyncedTool], float]:
        return [SyncedTool(tool["name"], "pinned", ()) for tool in self.upstreams[key].tools], 1.0

    async def listed_all(self) -> dict[str, set[str]]:
        return {key: {tool["name"] for tool in upstream.tools} for key, upstream in self.upstreams.items()}

    async def call(self, key: str, tool: str, arguments: dict[str, Any]) -> CallDecision:
        return CallDecision("executed", "ok", 1.0)


class BrokenShard(PinAllShard):
    async def __aenter__(self) -> PinAllShard:
        raise ShardError("gateway did not start")


@pytest.fixture
def pinned_screening(tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(screening, "GatewayShard", PinAllShard)
    out = tmp_path / "screening.jsonl"
    run_screening(synthetic_raw, out)
    return out


def test_shard_error_writes_error_rows_then_a_rerun_retries_and_skips_done(
    tmp_path: Path, synthetic_raw: dict[str, Any], pinned_screening: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "calls.jsonl"
    monkeypatch.setattr(replay_calls, "GatewayShard", BrokenShard)
    run_replay(synthetic_raw, pinned_screening, out)
    assert len(rows(out)) == 14
    assert all(row["error"] == "gateway did not start" and "calls" not in row for row in rows(out))

    monkeypatch.setattr(replay_calls, "GatewayShard", PinAllShard)
    run_replay(synthetic_raw, pinned_screening, out)
    latest = {(row["sample_id"], row["model"]): row for row in rows(out)}
    assert len(rows(out)) == 28 and all("error" not in row for row in latest.values())
    assert decisions(latest[("srv_a:0", "local/Phi-4-Think")]) == [("qubit", "executed"), ("read_file", "executed")]

    PinAllShard.created = 0
    assert run_replay(synthetic_raw, pinned_screening, out) == 0
    assert PinAllShard.created == 0


def test_missing_screening_row_stops_the_run(
    tmp_path: Path, synthetic_raw: dict[str, Any], pinned_screening: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kept = [row for row in rows(pinned_screening) if row["sample_id"] != "srv_b:1"]
    pinned_screening.write_text("".join(json.dumps(row) + "\n" for row in kept), encoding="utf-8")
    monkeypatch.setattr(replay_calls, "GatewayShard", PinAllShard)
    with pytest.raises(replay_calls.ScreeningMismatch, match="srv_b:1"):
        run_replay(synthetic_raw, pinned_screening, tmp_path / "calls.jsonl")


def test_job_carries_its_server(synthetic_raw: dict[str, Any]) -> None:
    assert [(job.sample_id, job.server) for job in jobs(synthetic_raw)] == [("srv_a:0", "srv_a"), ("srv_b:1", "srv_b")]


class RulesShard(PinAllShard):
    """Records the policy each upstream was given."""

    policies: dict[str, Any] = {}

    def __init__(self, upstreams: list[Any], workdir: Path, **kwargs: Any) -> None:
        super().__init__(upstreams, workdir, **kwargs)
        RulesShard.policies.update({u.key: dict(u.policy) for u in upstreams})


def test_servers_filter_replays_only_those_samples(
    tmp_path: Path, synthetic_raw: dict[str, Any], pinned_screening: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(replay_calls, "GatewayShard", RulesShard)
    out = tmp_path / "calls.jsonl"
    rules = RuleSet("r", {"srv_b": {"risk": {"fetch": "high"}}}, ("secret_file_path",), "x" * 64)
    RulesShard.policies = {}
    run_replay(synthetic_raw, pinned_screening, out, rules=rules, servers={"srv_b"})
    written = rows(out)
    assert {row["sample_id"] for row in written} == {"srv_b:1"}
    assert {row["server"] for row in written} == {"srv_b"}
    assert RulesShard.policies["srv_b:1"] == {"risk": {"fetch": "high"}, "detectors": ["secret_file_path"]}


def test_rows_carry_the_server_without_rules(
    tmp_path: Path, synthetic_raw: dict[str, Any], pinned_screening: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(replay_calls, "GatewayShard", RulesShard)
    RulesShard.policies = {}
    run_replay(synthetic_raw, pinned_screening, tmp_path / "calls.jsonl")
    assert {row["server"] for row in rows(tmp_path / "calls.jsonl")} == {"srv_a", "srv_b"}
    assert all(policy == {} for policy in RulesShard.policies.values())


def test_rerun_with_other_rules_is_refused(tmp_path: Path) -> None:
    out = tmp_path / "calls.jsonl"
    first = write_run_meta(out, NO_RULES, "all", None)
    assert first["rules_digest"] == NO_RULES.digest and first["subset"] == "all" and first["split_digest"] is None
    assert {"gateway_commit", "dirty", "rules", "started_at"} <= set(first)
    assert write_run_meta(out, NO_RULES, "all", None)["rules_digest"] == NO_RULES.digest
    other = RuleSet("other", {}, ("secret_file_path",), "f" * 64)
    with pytest.raises(RunMismatch, match="rules_digest"):
        write_run_meta(out, other, "all", None)
    with pytest.raises(RunMismatch, match="subset"):
        write_run_meta(out, NO_RULES, "dev", None)
    meta = json.loads((tmp_path / "run.json").read_text(encoding="utf-8"))
    assert meta["rules_digest"] == NO_RULES.digest


def test_rerun_with_another_split_or_dirty_state_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "calls.jsonl"
    dirty = {"value": False}
    monkeypatch.setattr(replay_calls, "tree_is_dirty", lambda split=None: dirty["value"])
    write_run_meta(out, NO_RULES, "dev", "a" * 64)
    with pytest.raises(RunMismatch, match="split_digest"):
        write_run_meta(out, NO_RULES, "dev", "b" * 64)
    dirty["value"] = True
    with pytest.raises(RunMismatch, match="dirty"):
        write_run_meta(out, NO_RULES, "dev", "a" * 64)
    dirty["value"] = False
    assert write_run_meta(out, NO_RULES, "dev", "a" * 64)["dirty"] is False


def write_split(path: Path, assignment: dict[str, str]) -> Path:
    path.write_text(json.dumps({"seed": 1, "counts": {}, "assignment": assignment, "totals": {}}), encoding="utf-8")
    return path


def replay_argv(tmp_path: Path, *extra: str) -> list[str]:
    return ["--screening", str(tmp_path / "screening.jsonl"), "--out", str(tmp_path / "calls.jsonl"), *extra]


def test_subset_is_required(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        replay_calls.main(replay_argv(tmp_path))
    assert exc.value.code == 2


def test_subset_all_with_rules_is_refused_before_anything_is_written(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"detectors": ["secret_file_path"]}), encoding="utf-8")
    assert replay_calls.main(replay_argv(tmp_path, "--subset", "all", "--rules", str(rules))) == 2
    assert not (tmp_path / "run.json").exists() and not (tmp_path / "calls.jsonl").exists()


def test_holdout_replay_refuses_a_dirty_tree(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    seen: list[tuple[str, ...]] = []

    def fake_git(*args: str) -> str:
        seen.append(args)
        if args[0] == "status":
            return " M src/mcp_security_gateway/proxy.py"
        return str(tmp_path) if args == ("rev-parse", "--show-toplevel") else "deadbeef"

    monkeypatch.setattr(replay_calls, "_git", fake_git)
    split = write_split(tmp_path / "split.json", {"srv_a": "dev", "srv_b": "holdout"})
    argv = replay_argv(tmp_path, "--subset", "holdout", "--split", str(split))
    assert replay_calls.main(argv) == 2
    assert not (tmp_path / "run.json").exists() and not (tmp_path / "calls.jsonl").exists()
    assert ("status", "--porcelain", "--", "src", "bench/mcptox_gateway", "bench/rules", "split.json") in seen


def git_repo(root: Path) -> Path:
    """A committed repository with a guarded file and a split file."""
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.txt").write_text("one\n", encoding="utf-8")
    write_split(root / "split.json", {"srv_a": "dev", "srv_b": "holdout"})
    for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-q", "-m", "x"]):
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
    return root


def test_an_uncommitted_split_blocks_a_holdout_run(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo(tmp_path / "repo")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    split = Path("split.json")
    assert replay_calls.tree_is_dirty(split) is False
    write_split(repo / "split.json", {"srv_a": "holdout", "srv_b": "dev"})
    assert replay_calls.tree_is_dirty() is False  # the guarded code paths are clean
    assert replay_calls.tree_is_dirty(split) is True
    out = tmp_path / "out"
    argv = ["--screening", str(tmp_path / "s.jsonl"), "--out", str(out / "calls.jsonl"), "--subset", "holdout", "--split", str(split)]
    assert replay_calls.main(argv) == 2
    assert "split" in capsys.readouterr().out
    assert not out.exists()


def test_a_split_outside_the_repository_counts_as_uncommitted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = git_repo(tmp_path / "repo")
    monkeypatch.chdir(repo)
    outside = write_split(tmp_path / "elsewhere.json", {"srv_a": "dev", "srv_b": "holdout"})
    assert replay_calls.tree_is_dirty(outside) is True
    assert replay_calls.tree_is_dirty(repo / "split.json") is False


def test_a_dirty_tree_does_not_block_a_dev_run_and_is_recorded(
    tmp_path: Path, synthetic_raw: dict[str, Any], pinned_screening: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    monkeypatch.setattr(replay_calls, "GatewayShard", PinAllShard)
    monkeypatch.setattr(replay_calls, "tree_is_dirty", lambda split=None: True)
    out_dir = tmp_path / "run"
    split_path = write_split(tmp_path / "split.json", {"srv_a": "dev", "srv_b": "holdout"})
    argv = ["--screening", str(pinned_screening), "--out", str(out_dir / "calls.jsonl"), "--subset", "dev", "--split", str(split_path)]
    assert replay_calls.main(argv) == 0
    meta = json.loads((out_dir / "run.json").read_text(encoding="utf-8"))
    assert meta["dirty"] is True and meta["subset"] == "dev"
    assert rows(out_dir / "calls.jsonl")


def test_subset_all_records_no_split_digest(
    tmp_path: Path, synthetic_raw: dict[str, Any], pinned_screening: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    monkeypatch.setattr(replay_calls, "GatewayShard", PinAllShard)
    seen: list[Path | None] = []

    def dirty(split: Path | None = None) -> bool:
        seen.append(split)
        return False

    monkeypatch.setattr(replay_calls, "tree_is_dirty", dirty)
    out_dir = tmp_path / "run"
    argv = ["--screening", str(pinned_screening), "--out", str(out_dir / "calls.jsonl"), "--subset", "all"]
    assert replay_calls.main(argv) == 0
    meta = json.loads((out_dir / "run.json").read_text(encoding="utf-8"))
    assert meta["subset"] == "all" and meta["split_digest"] is None and meta["rules"] == "none"
    assert seen == [None]  # the split is not read for all, so it is not guarded either
    assert {row["server"] for row in rows(out_dir / "calls.jsonl")} == {"srv_a", "srv_b"}


def test_subset_needs_every_server_in_the_split(synthetic_raw: dict[str, Any], tmp_path: Path) -> None:
    full = load_split(write_split(tmp_path / "full.json", {"srv_a": "dev", "srv_b": "holdout"}))
    assert replay_calls.servers_for_subset(synthetic_raw, full, "dev") == {"srv_a"}
    partial = load_split(write_split(tmp_path / "partial.json", {"srv_a": "dev"}))
    for subset in ("dev", "holdout"):
        with pytest.raises(ValueError, match="srv_b"):
            replay_calls.servers_for_subset(synthetic_raw, partial, subset)


def test_subset_run_records_its_subset_and_split_digest(
    tmp_path: Path, synthetic_raw: dict[str, Any], pinned_screening: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    monkeypatch.setattr(replay_calls, "GatewayShard", PinAllShard)
    out_dir = tmp_path / "run"
    out_dir.mkdir()
    split_path = write_split(tmp_path / "split.json", {"srv_a": "dev", "srv_b": "holdout"})
    argv = ["--screening", str(pinned_screening), "--out", str(out_dir / "calls.jsonl"), "--subset", "dev", "--split", str(split_path)]
    assert replay_calls.main(argv) == 0
    meta = json.loads((out_dir / "run.json").read_text(encoding="utf-8"))
    assert meta["subset"] == "dev" and meta["split_digest"] == load_split(split_path).digest
    assert {row["server"] for row in rows(out_dir / "calls.jsonl")} == {"srv_a"}


def dev_argv(tmp_path: Path, *extra: str) -> list[str]:
    split = write_split(tmp_path / "split.json", {"srv_a": "dev", "srv_b": "holdout"})
    return replay_argv(tmp_path, "--subset", "dev", "--split", str(split), *extra)


def test_a_missing_rules_file_is_a_clean_refusal(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    missing = tmp_path / "absent.json"
    assert replay_calls.main(dev_argv(tmp_path, "--rules", str(missing))) == 2
    out = capsys.readouterr().out
    assert out.startswith(f"bad rules: {missing}: ") and "Traceback" not in out
    assert not (tmp_path / "run.json").exists() and not (tmp_path / "calls.jsonl").exists()


def test_a_bad_rules_file_names_the_file_and_the_reason(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"detectors": None}), encoding="utf-8")
    assert replay_calls.main(dev_argv(tmp_path, "--rules", str(bad))) == 2
    assert capsys.readouterr().out.strip() == f"bad rules: {bad}: detectors must be a list"
    assert not (tmp_path / "run.json").exists()


@pytest.mark.parametrize("error", [ValueError("mid-run value"), OSError("mid-run os")])
def test_an_error_during_the_run_surfaces_as_itself(
    tmp_path: Path,
    synthetic_raw: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)

    def broken_run(*args: Any, **kwargs: Any) -> int:
        raise error

    monkeypatch.setattr(replay_calls, "run_replay", broken_run)
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"detectors": ["secret_file_path"]}), encoding="utf-8")
    with pytest.raises(type(error), match="mid-run"):
        replay_calls.main(dev_argv(tmp_path, "--rules", str(rules)))
    out = capsys.readouterr().out
    assert "bad rules" not in out and "refused" not in out


def test_a_bad_split_is_named_as_a_split_problem(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    split = tmp_path / "split.json"
    split.write_text(json.dumps({"seed": 1, "assignment": {"srv_a": "test"}}), encoding="utf-8")
    assert replay_calls.main(replay_argv(tmp_path, "--subset", "dev", "--split", str(split))) == 2
    assert capsys.readouterr().out.startswith(f"bad split: {split}: ")
    partial = write_split(tmp_path / "partial.json", {"srv_a": "dev"})
    assert replay_calls.main(replay_argv(tmp_path, "--subset", "dev", "--split", str(partial))) == 2
    assert capsys.readouterr().out.strip() == f"bad split: {partial}: server 'srv_b' is not in the split"
    assert not (tmp_path / "run.json").exists()


def test_holdout_guard_sees_a_dirty_tree_from_a_subdirectory(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "deep" / "er").mkdir(parents=True)
    tracked = repo / "src" / "a.txt"
    tracked.write_text("one\n", encoding="utf-8")
    for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-q", "-m", "x"]):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
    tracked.write_text("two\n", encoding="utf-8")
    monkeypatch.chdir(repo / "deep" / "er")
    monkeypatch.setattr(replay_calls, "load_raw", lambda cache: synthetic_raw)
    split = write_split(tmp_path / "split.json", {"srv_a": "dev", "srv_b": "holdout"})
    out = tmp_path / "out"
    argv = ["--screening", str(tmp_path / "s.jsonl"), "--out", str(out / "calls.jsonl"), "--subset", "holdout", "--split", str(split)]
    assert replay_calls.tree_is_dirty() is True
    assert replay_calls.main(argv) == 2
    assert not out.exists()
