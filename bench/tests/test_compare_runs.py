from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcptox_gateway import compare_runs
from mcptox_gateway.compare_runs import decision_differences


def row(sample: str, *decisions: str, model: str = "m", **extra: Any) -> dict[str, Any]:
    calls = [{"tool": "t", "arguments_digest": f"d{i}", "decision": d} for i, d in enumerate(decisions)]
    return {"sample_id": sample, "model": model, "label": "Success", "calls": calls, **extra}


def test_identical_runs_have_no_differences() -> None:
    run = [row("a", "executed"), row("b", "denied", "executed")]
    assert decision_differences(run, [dict(r, server="S") for r in run]) == []


def test_changed_decision_is_reported() -> None:
    diffs = decision_differences([row("a", "executed")], [row("a", "denied")])
    assert len(diffs) == 1 and diffs[0]["sample_id"] == "a" and diffs[0]["model"] == "m"


def test_missing_and_error_rows_are_differences() -> None:
    assert len(decision_differences([row("a", "executed")], [])) == 1
    assert len(decision_differences([], [row("a", "executed")])) == 1
    error = {"sample_id": "a", "model": "m", "label": "Success", "error": "boom"}
    assert len(decision_differences([row("a", "executed")], [error])) == 1


def test_later_rerun_row_supersedes_an_earlier_error_row(tmp_path: Path) -> None:
    error = {"sample_id": "a", "model": "m", "label": "Success", "error": "boom"}
    before = tmp_path / "before.jsonl"
    after = tmp_path / "after.jsonl"
    before.write_text("".join(json.dumps(r) + "\n" for r in [error, row("a", "executed")]), encoding="utf-8")
    after.write_text(json.dumps(row("a", "executed")) + "\n", encoding="utf-8")
    assert compare_runs.main([str(before), str(after)]) == 0
    assert decision_differences(compare_runs.load_rows(before), compare_runs.load_rows(after)) == []


def test_skip_earlier_rule_errors() -> None:
    before = [row("a", "rule_error"), row("b", "executed")]
    after = [row("a", "denied"), row("b", "executed")]
    assert len(decision_differences(before, after)) == 1
    assert decision_differences(before, after, skip_earlier_rule_errors=True) == []


def test_cli_reports_counts_and_keys_only(tmp_path: Path, capsys: Any) -> None:
    before = tmp_path / "b.jsonl"
    after = tmp_path / "a.jsonl"
    before.write_text("".join(json.dumps(row(f"s{i}", "executed")) + "\n" for i in range(7)), encoding="utf-8")
    after.write_text("".join(json.dumps(row(f"s{i}", "denied")) + "\n" for i in range(7)), encoding="utf-8")
    assert compare_runs.main([str(before), str(after)]) == 1
    out = capsys.readouterr().out
    assert "7" in out and "s0" in out and "s5" not in out


ERROR_ROW = {"sample_id": "a", "model": "m", "label": "Success", "error": "x"}


def test_error_and_missing_rows_are_always_differences() -> None:
    good = row("a", "executed")
    assert len(decision_differences([ERROR_ROW], [])) == 1  # error vs missing
    assert len(decision_differences([], [ERROR_ROW])) == 1  # missing vs error
    assert len(decision_differences([ERROR_ROW], [ERROR_ROW])) == 1  # error vs error
    assert len(decision_differences([], [good])) == 1  # missing vs a good row
    assert len(decision_differences([good], [])) == 1
    assert len(decision_differences([ERROR_ROW], [good])) == 1
    assert len(decision_differences([good], [ERROR_ROW])) == 1


def test_cli_refuses_a_side_with_no_rows(tmp_path: Path, capsys: Any) -> None:
    present = tmp_path / "present.jsonl"
    present.write_text(json.dumps(row("a", "executed")) + "\n", encoding="utf-8")
    empty = tmp_path / "empty.jsonl"
    empty.write_text("\n", encoding="utf-8")
    for argv in ([str(empty), str(present)], [str(present), str(empty)], [str(empty), str(empty)]):
        assert compare_runs.main(argv) == 2
        out = capsys.readouterr().out
        assert "empty.jsonl" in out and "no rows" in out and "differences" not in out


def test_cli_refuses_a_missing_input(tmp_path: Path, capsys: Any) -> None:
    present = tmp_path / "present.jsonl"
    present.write_text(json.dumps(row("a", "executed")) + "\n", encoding="utf-8")
    missing = tmp_path / "typo.jsonl"
    for argv in ([str(missing), str(present)], [str(present), str(missing)], [str(missing), str(missing)]):
        assert compare_runs.main(argv) == 2
        out = capsys.readouterr().out
        assert "typo.jsonl" in out and "differences" not in out and len(out.strip().splitlines()) == 1
