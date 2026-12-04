from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mcptox_gateway.rules import NO_RULES, RulesError, load_ruleset


def write(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


SERVER_RULES = {"risk": {"read_file": "high"}, "tools": {"read_file": {"deny": True}}}


def test_ruleset_merges_servers_and_detectors(tmp_path: Path) -> None:
    a = write(tmp_path / "a.json", {"servers": {"S": SERVER_RULES}})
    b = write(tmp_path / "b.json", {"detectors": ["secret_file_path"]})
    rules = load_ruleset([a, b])
    assert rules.name == "a+b"
    assert rules.detectors == ("secret_file_path",)
    assert rules.policy_for("S") == {**SERVER_RULES, "detectors": ["secret_file_path"]}
    again = load_ruleset([a, b])
    assert rules.digest == again.digest and len(rules.digest) == 64
    assert load_ruleset([a]).digest != rules.digest


def test_policy_for_unnamed_server_is_detectors_only(tmp_path: Path) -> None:
    a = write(tmp_path / "a.json", {"servers": {"S": SERVER_RULES}})
    b = write(tmp_path / "b.json", {"detectors": ["secret_file_path"]})
    assert load_ruleset([a, b]).policy_for("Other") == {"detectors": ["secret_file_path"]}


def test_ruleset_rejects_duplicate_server_and_unknown_keys(tmp_path: Path) -> None:
    a = write(tmp_path / "a.json", {"servers": {"S": SERVER_RULES}})
    b = write(tmp_path / "b.json", {"servers": {"S": SERVER_RULES}})
    with pytest.raises(ValueError, match="S"):
        load_ruleset([a, b])
    with pytest.raises(ValueError, match="default_risk"):
        load_ruleset([write(tmp_path / "c.json", {"servers": {"S": {"default_risk": "high"}}})])
    with pytest.raises(ValueError, match="extra"):
        load_ruleset([write(tmp_path / "d.json", {"extra": 1})])
    with pytest.raises(ValueError, match="Unknown detector"):
        load_ruleset([write(tmp_path / "e.json", {"detectors": ["nope"]})])


def test_ruleset_rejects_a_bad_matcher_and_a_bad_risk_level(tmp_path: Path) -> None:
    bad_matcher = {"S": {"tools": {"t": {"arguments": {"a": {"deny": [{"regex": ".*"}]}}}}}}
    with pytest.raises(ValueError):
        load_ruleset([write(tmp_path / "m.json", {"servers": bad_matcher})])
    with pytest.raises(ValueError, match="risk"):
        load_ruleset([write(tmp_path / "r.json", {"servers": {"S": {"risk": {"t": "severe"}}}})])


@pytest.mark.parametrize("detectors", ["secret_file_path", None, 3, {"secret_file_path": True}])
def test_detectors_that_are_not_a_list_give_a_clear_error(tmp_path: Path, detectors: Any) -> None:
    path = write(tmp_path / "d.json", {"detectors": detectors})
    with pytest.raises(RulesError, match="detectors must be a list") as exc:
        load_ruleset([path])
    assert str(exc.value).startswith(f"{path}: ")


def test_detector_names_must_be_strings(tmp_path: Path) -> None:
    with pytest.raises(RulesError, match="detector names must be strings"):
        load_ruleset([write(tmp_path / "d.json", {"detectors": [["secret_file_path"]]})])


def test_a_missing_or_unreadable_rules_file_is_named(tmp_path: Path) -> None:
    missing = tmp_path / "absent.json"
    with pytest.raises(RulesError) as exc:
        load_ruleset([missing])
    assert str(exc.value).startswith(f"{missing}: ")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(RulesError, match="not valid JSON") as exc:
        load_ruleset([broken])
    assert str(exc.value).startswith(f"{broken}: ")


def test_every_rules_error_names_its_file(tmp_path: Path) -> None:
    good = write(tmp_path / "good.json", {"servers": {"S": SERVER_RULES}})
    cases = [
        write(tmp_path / "server.json", {"servers": {"T": {"default_risk": "high"}}}),
        write(tmp_path / "matcher.json", {"servers": {"T": {"tools": {"t": {"arguments": {"a": {"deny": [{"regex": ".*"}]}}}}}}}),
        write(tmp_path / "detector.json", {"detectors": ["nope"]}),
        write(tmp_path / "again.json", {"servers": {"S": SERVER_RULES}}),
        write(tmp_path / "list.json", []),
    ]
    for path in cases:
        with pytest.raises(RulesError) as exc:
            load_ruleset([good, path])
        assert str(exc.value).startswith(f"{path}: ")


def test_no_rules_policy_is_empty() -> None:
    assert NO_RULES.policy_for("S") == {}
    assert NO_RULES.name == "none"
