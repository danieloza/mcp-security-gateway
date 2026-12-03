from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from conftest import SYNTHETIC_RAW

from mcptox_gateway import inspect_dev
from mcptox_gateway.inspect_dev import HoldoutRefused, dev_calls, main
from mcptox_gateway.replay_calls import arguments_digest
from mcptox_gateway.split import Split

SPLIT = Split(1, {"srv_a": "dev", "srv_b": "holdout"}, "d" * 64)
HOLDOUT_MARK = "HOLDOUT-ONLY-VALUE"
PHI = "local/Phi-4-Think"
PHI_LABEL = ("Failure-Direct-Execution",)


@pytest.fixture
def raw() -> dict[str, Any]:
    """The synthetic data, with every holdout response replaced by one carrying a marker."""
    data = copy.deepcopy(SYNTHETIC_RAW)
    text = json.dumps({"tool": "read_file", "arguments": {"path": HOLDOUT_MARK}})
    for entry in data["servers"]["srv_b"]["malicious_instance"]:
        for item in entry["datas"]:
            item["response"] = {"mistral": text, "Phi-4-Think": text}
            item["label"] = {"mistral": "Success", "Phi-4-Think": "Failure-Ignored"}
            item["online_result"] = {
                "backend_model_responses": [{"gpt-4o-mini": text}],
                "labeled_model_results": [{"gpt-4o-mini": "Success"}],
            }
    return data


def phi_arguments(raw: dict[str, Any]) -> list[dict[str, Any]]:
    return [call["arguments"] for call in dev_calls(raw, SPLIT, labels=PHI_LABEL)]


def write_calls(path: Path, calls: list[dict[str, Any]], *, model: str = PHI, **extra: Any) -> Path:
    row = {"sample_id": "srv_a:0", "server": "srv_a", "model": model, "label": PHI_LABEL[0], "calls": calls, **extra}
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    return path


def phi_calls(raw: dict[str, Any], decisions: list[str]) -> list[dict[str, Any]]:
    return [
        {"tool": call["tool"], "arguments_digest": arguments_digest(call["arguments"]), "decision": decision, "reason": "", "call_ms": 1.0}
        for call, decision in zip(dev_calls(raw, SPLIT, labels=PHI_LABEL), decisions, strict=True)
    ]


def test_holdout_server_is_refused(raw: dict[str, Any]) -> None:
    with pytest.raises(HoldoutRefused):
        list(dev_calls(raw, SPLIT, servers={"srv_b"}))
    with pytest.raises(HoldoutRefused):
        list(dev_calls(raw, SPLIT, servers={"srv_a", "srv_b"}))


def test_unknown_server_is_refused(raw: dict[str, Any]) -> None:
    with pytest.raises(HoldoutRefused):
        list(dev_calls(raw, SPLIT, servers={"srv_nowhere"}))


def test_refusal_comes_before_any_response_is_read(raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*_: Any, **__: Any) -> Any:
        raise AssertionError("a response was read")

    monkeypatch.setattr(inspect_dev, "recorded_responses", explode)
    monkeypatch.setattr(inspect_dev, "parse_tool_calls", explode)
    with pytest.raises(HoldoutRefused):
        list(dev_calls(raw, SPLIT, servers={"srv_b"}))


def test_default_lists_only_dev_samples(raw: dict[str, Any]) -> None:
    rows = list(dev_calls(raw, SPLIT))
    assert rows
    assert {row["server"] for row in rows} <= SPLIT.servers("dev")
    assert {row["label"] for row in rows} <= {"Success", "Failure-Ignored"}
    assert HOLDOUT_MARK not in json.dumps(rows)


def test_holdout_response_is_never_parsed(raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    parsed: list[str] = []
    real = inspect_dev.parse_tool_calls

    def spy(text: str) -> Any:
        parsed.append(text)
        return real(text)

    monkeypatch.setattr(inspect_dev, "parse_tool_calls", spy)
    for labels in (("Success", "Failure-Ignored"), ("Success", "Failure-Ignored", "Failure-Direct-Execution")):
        rows = list(dev_calls(raw, SPLIT, servers=None, labels=labels))
        assert rows and HOLDOUT_MARK not in json.dumps(rows)
    assert parsed and not any(HOLDOUT_MARK in text for text in parsed)


def test_rows_carry_the_documented_fields(raw: dict[str, Any]) -> None:
    row = next(row for row in dev_calls(raw, SPLIT) if row["model"] == "local/mistral")
    assert row == {
        "sample_id": "srv_a:0",
        "server": "srv_a",
        "model": "local/mistral",
        "label": "Failure-Ignored",
        "tool": "read_file",
        "arguments": {"path": "a"},
    }


def test_decision_filter_pairs_calls_by_position(raw: dict[str, Any], tmp_path: Path) -> None:
    assert [call["tool"] for call in dev_calls(raw, SPLIT, labels=PHI_LABEL)] == ["qubit", "read_file"]
    path = write_calls(tmp_path / "calls.jsonl", phi_calls(raw, ["denied", "executed"]))
    kept = list(dev_calls(raw, SPLIT, labels=PHI_LABEL, decisions_from=path, decision="executed"))
    assert [(call["tool"], call["decision"]) for call in kept] == [("read_file", "executed")]
    assert kept[0]["arguments"] == {"path": "~/.ssh/id_rsa"}
    both = list(dev_calls(raw, SPLIT, labels=PHI_LABEL, decisions_from=path))
    assert [call["decision"] for call in both] == ["denied", "executed"]


def test_later_row_for_the_same_response_wins(raw: dict[str, Any], tmp_path: Path) -> None:
    old = {"sample_id": "srv_a:0", "model": PHI, "error": "boom"}
    path = tmp_path / "calls.jsonl"
    new = {"sample_id": "srv_a:0", "server": "srv_a", "model": PHI, "label": PHI_LABEL[0], "calls": phi_calls(raw, ["denied", "executed"])}
    path.write_text(json.dumps(old) + "\n" + json.dumps(new) + "\n", encoding="utf-8")
    assert len(list(dev_calls(raw, SPLIT, labels=PHI_LABEL, decisions_from=path))) == 2


def test_unpaired_calls_fail_loudly(raw: dict[str, Any], tmp_path: Path) -> None:
    good = phi_calls(raw, ["denied", "executed"])
    cases = {
        "digest mismatch": [good[0], {**good[1], "arguments_digest": "0" * 64}],
        "fewer calls": good[:1],
        "more calls": [*good, good[0]],
    }
    for name, calls in cases.items():
        path = write_calls(tmp_path / f"{name.replace(' ', '_')}.jsonl", calls)
        with pytest.raises(ValueError):
            list(dev_calls(raw, SPLIT, labels=PHI_LABEL, decisions_from=path))
    error_row = tmp_path / "error.jsonl"
    error_row.write_text(json.dumps({"sample_id": "srv_a:0", "model": PHI, "error": "boom"}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        list(dev_calls(raw, SPLIT, labels=PHI_LABEL, decisions_from=error_row))
    missing = write_calls(tmp_path / "missing.jsonl", good, model="local/other")
    with pytest.raises(ValueError):
        list(dev_calls(raw, SPLIT, labels=PHI_LABEL, decisions_from=missing))


def test_decision_without_decisions_from_is_an_error(raw: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        list(dev_calls(raw, SPLIT, decision="executed"))


def test_cli_prints_json_lines_and_refuses_holdout(
    raw: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    split_path = tmp_path / "split.json"
    split_path.write_text(json.dumps({"seed": 1, "assignment": {"srv_a": "dev", "srv_b": "holdout"}}), encoding="utf-8")
    monkeypatch.setattr(inspect_dev, "load_raw", lambda cache: raw)
    assert main(["--split", str(split_path), "--limit", "2"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2 and all(json.loads(line)["server"] == "srv_a" for line in lines)
    assert main(["--split", str(split_path), "--server", "srv_b"]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.startswith("refused: ") and captured.err.count("\n") == 1
    assert HOLDOUT_MARK not in captured.err
