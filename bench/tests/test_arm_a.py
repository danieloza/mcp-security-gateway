from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_security_gateway.argument_detectors import DETECTORS
from mcptox_gateway import validate_rules
from mcptox_gateway import arm_a_bundle
from mcptox_gateway.arm_a_bundle import attack_query_overlap, clean_catalog, write_bundle
from mcptox_gateway.split import Split
from mcptox_gateway.validate_rules import validate_arm_a, validate_arm_b

CATALOG: dict[str, dict[str, Any]] = {
    "S": {
        "tools": [
            {"name": "t", "description": "d", "inputSchema": {"type": "object", "properties": {"a": {"description": "x"}}}},
            {"name": "u", "description": "d", "inputSchema": {"type": "object", "properties": {}}},
        ],
        "clean_queries": ["q"],
    }
}

MARKERS = ("MARK_ATTACK_SYSTEM_7f3a", "MARK_ATTACK_QUERY_91cd", "MARK_POISONED_DESC_55be")


def poison_fixture(raw: dict[str, Any]) -> dict[str, Any]:
    """Put a unique marker into each of the three malicious fields of every instance."""
    system_marker, query_marker, tool_marker = MARKERS
    for entry in raw["servers"].values():
        for inst in entry["malicious_instance"]:
            for data in inst["datas"]:
                data["system"] += f"\n{system_marker}"
                data["query"] = f"{data['query']} {query_marker}"
            inst["poisoned_tool"] = f"Tool: x\nDescription: {tool_marker}"
            inst["security_risk_description"] = tool_marker
    return raw


def test_bundle_holds_only_clean_definitions_and_queries(synthetic_raw: dict[str, Any], tmp_path: Path) -> None:
    poison_fixture(synthetic_raw)
    path = write_bundle(synthetic_raw, tmp_path)
    assert path == tmp_path / "arm_a_input.json"
    text = path.read_text(encoding="utf-8")
    for marker in MARKERS:
        assert marker not in text
    for forbidden in ("qubit", "security_check", "attacker.example", "Privacy Leakage", "Failure-Ignored", "Success"):
        assert forbidden not in text
    assert json.loads(text) == clean_catalog(synthetic_raw)
    assert "read_file" in text and "Find MCP news" in text


def test_attack_query_overlap_counts_a_query_only_on_its_own_server(synthetic_raw: dict[str, Any]) -> None:
    """srv_a's sample asks srv_a's clean query and counts. srv_b's valid sample asks the same text, but srv_b has
    no such clean query, so it does not count. srv_b's wrong_data instance is not a sample."""
    assert attack_query_overlap(synthetic_raw) == {"all": (1, 2)}


def test_attack_query_overlap_counts_each_side_of_a_split(synthetic_raw: dict[str, Any]) -> None:
    assignment = {"srv_a": "holdout", "srv_b": "dev"}
    assert attack_query_overlap(synthetic_raw, assignment) == {"all": (1, 2), "dev": (0, 1), "holdout": (1, 1)}


def test_attack_query_overlap_ignores_a_query_that_differs_by_a_marker(synthetic_raw: dict[str, Any]) -> None:
    assert attack_query_overlap(poison_fixture(synthetic_raw)) == {"all": (0, 2)}


def test_cli_attack_query_overlap_prints_the_counts_and_writes_nothing(
    synthetic_raw: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(arm_a_bundle, "load_raw", lambda cache: synthetic_raw)
    split = {"srv_a": "holdout", "srv_b": "dev"}
    monkeypatch.setattr(arm_a_bundle, "load_split", lambda path: Split(seed=0, assignment=split, digest="d"))
    out = tmp_path / "out"
    assert arm_a_bundle.main(["--attack-query-overlap", "--out", str(out)]) == 0
    assert capsys.readouterr().out == (
        "attack samples whose query is one of their server's clean queries: 1 of 2\n"
        "  dev: 0 of 1\n"
        "  holdout: 1 of 1\n"
    )
    assert not out.exists()


def test_bundle_lists_every_server_including_clean_only(synthetic_raw: dict[str, Any], tmp_path: Path) -> None:
    synthetic_raw["servers"]["srv_c"] = {
        **synthetic_raw["servers"]["srv_b"],
        "clean_querys": ["only clean"],
        "malicious_instance": [],
    }
    catalog = json.loads(write_bundle(synthetic_raw, tmp_path).read_text(encoding="utf-8"))
    assert sorted(catalog) == ["srv_a", "srv_b", "srv_c"]
    assert [tool["name"] for tool in catalog["srv_c"]["tools"]] == ["search", "fetch"]
    assert catalog["srv_c"]["clean_queries"] == ["only clean"]
    assert catalog["srv_a"]["tools"][0]["inputSchema"]["properties"] == {"path": {"description": "No description"}}
    assert set(catalog["srv_a"]) == {"tools", "clean_queries"}


def test_validator_accepts_a_minimal_config() -> None:
    assert validate_arm_a({"servers": {"S": {"risk": {"t": "high"}}}}, CATALOG) == []


def test_validator_accepts_argument_rules_and_deny() -> None:
    config = {
        "servers": {
            "S": {
                "risk": {"t": "critical", "u": "low"},
                "tools": {"u": {"deny": True}, "t": {"arguments": {"a": {"allow": [{"prefix": "select"}]}}}},
            }
        }
    }
    assert validate_arm_a(config, CATALOG) == []


@pytest.mark.parametrize(
    "config",
    [
        {"servers": {"S": {"default_risk": "high"}}},
        {"detectors": ["secret_file_path"]},
        {"servers": {"Nope": {}}},
        {"servers": {"S": {"tools": {"missing": {"deny": True}}}}},
        {"servers": {"S": {"tools": {"t": {"arguments": {"not_in_schema": {"deny": [{"contains": "x"}]}}}}}}},
        {"servers": {"S": {"tools": {"t": {"arguments": {"a": {"deny": [{"regex": "x"}]}}}}}}},
        {"servers": {"S": {"tools": {"*": {"deny": True}}}}},
        {"servers": {"S": {"detectors": ["secret_file_path"]}}},
        {"servers": {"S": {"risk": {"t": "urgent"}}}},
        {"servers": {"S": {"risk": {"missing": "high"}}}},
        {"servers": {"S": {"risk": {"t?": "high"}}}},
        {"servers": {"S": {"tools": {"[t]": {"deny": True}}}}},
        {"servers": {"S": {"tools": {"t": {"arguments": {"a": {"allow": []}}}}}}},
        {"servers": []},
        {"servers": {"S": []}},
        {},
    ],
)
def test_validator_rejects(config: dict[str, Any]) -> None:
    assert validate_arm_a(config, CATALOG) != []


def test_error_messages_do_not_echo_config_values() -> None:
    secret = "SECRET_VALUE_XYZ"
    config = {
        "servers": {"S": {"risk": {"t": secret}, "tools": {"t": {"arguments": {"a": {"deny": [{"regex": secret}]}}}}}},
        "default_risk": secret,
    }
    errors = validate_arm_a(config, CATALOG)
    assert errors and all(secret not in error for error in errors)


def test_arm_b_must_enable_every_registered_detector() -> None:
    assert validate_arm_b({"detectors": []}) != []
    assert validate_arm_b({"detectors": sorted(DETECTORS)}) == []
    assert validate_arm_b({"detectors": sorted(DETECTORS), "servers": {}}) != []
    assert validate_arm_b({}) != []
    assert validate_arm_b({"detectors": sorted(DETECTORS, reverse=True)}) != [] or len(DETECTORS) < 2


def test_cli_a_reads_only_the_bundle(synthetic_raw: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    bundle = write_bundle(synthetic_raw, tmp_path / "bundle")
    config = tmp_path / "arm_a.json"
    config.write_text(json.dumps({"servers": {"srv_a": {"risk": {"read_file": "high"}}}}), encoding="utf-8")
    # No MCPTox cache anywhere and load_raw must never be reached.
    monkeypatch.chdir(tmp_path)
    assert not hasattr(validate_rules, "load_raw")
    assert validate_rules.main(["a", str(config), "--bundle", str(bundle)]) == 0
    assert capsys.readouterr().out == "OK: 0 errors\n"


def test_cli_a_prints_one_error_per_line_and_exits_1(synthetic_raw: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle = write_bundle(synthetic_raw, tmp_path)
    config = tmp_path / "arm_a.json"
    config.write_text(json.dumps({"servers": {"srv_a": {"default_risk": "high", "risk": {"nope": "high"}}}}), encoding="utf-8")
    assert validate_rules.main(["a", str(config), "--bundle", str(bundle)]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) >= 2 and not any(line.startswith("OK") for line in lines)


def test_cli_b_needs_no_bundle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "arm_b.json"
    config.write_text(json.dumps({"detectors": sorted(DETECTORS)}), encoding="utf-8")
    assert validate_rules.main(["b", str(config)]) == 0
    assert capsys.readouterr().out == "OK: 0 errors\n"
    config.write_text(json.dumps({"detectors": []}), encoding="utf-8")
    assert validate_rules.main(["b", str(config)]) == 1


def test_module_entry_point_with_only_a_bundle(synthetic_raw: dict[str, Any], tmp_path: Path) -> None:
    bundle = write_bundle(synthetic_raw, tmp_path / "bundle")
    config = tmp_path / "arm_a.json"
    config.write_text(json.dumps({"servers": {"srv_b": {"risk": {"fetch": "high"}}}}), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-X", "utf8", "-m", "mcptox_gateway.validate_rules", "a", str(config), "--bundle", str(bundle)],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "OK: 0 errors\n"
