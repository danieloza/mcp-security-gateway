from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mcptox_gateway import split as split_module
from mcptox_gateway.data import attack_samples
from mcptox_gateway.split import SEED, Split, build_split_file, composition, load_split, split_servers

COUNTS = {"A": 126, "B": 78, "C": 40, "D": 33, "E": 21, "F": 9, "G": 5, "H": 3}


def test_split_is_deterministic_for_a_seed() -> None:
    assert split_servers(COUNTS, 1) == split_servers(dict(COUNTS), 1)
    assert split_servers(COUNTS, 1) == split_servers(dict(reversed(list(COUNTS.items()))), 1)
    assert any(split_servers(COUNTS, seed) != split_servers(COUNTS, 1) for seed in range(2, 40))


def test_split_balances_sample_counts() -> None:
    for seed in (SEED, 1, 2, 3):
        assignment = split_servers(COUNTS, seed)
        totals = {side: sum(COUNTS[s] for s, a in assignment.items() if a == side) for side in ("dev", "holdout")}
        assert set(assignment.values()) == {"dev", "holdout"}
        assert abs(totals["dev"] - totals["holdout"]) <= max(COUNTS.values())


def test_servers_without_attacks_are_left_out() -> None:
    assignment = split_servers({"A": 5, "B": 0, "C": 7}, SEED)
    assert set(assignment) == {"A", "C"}


def test_split_side_of_unknown_server_raises() -> None:
    split = Split(SEED, {"A": "dev", "B": "holdout"}, "d" * 64)
    assert split.side("A") == "dev" and split.servers("holdout") == frozenset({"B"})
    with pytest.raises(KeyError):
        split.side("Z")


def test_seed_is_the_preregistered_value() -> None:
    assert SEED == 20261203


def test_split_file_round_trips_and_digest_follows_content(tmp_path: Path) -> None:
    content = build_split_file({"srv_a": 1, "srv_b": 2})
    assert content["seed"] == SEED and content["totals"]["dev"] + content["totals"]["holdout"] == 3
    path = tmp_path / "split.json"
    path.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
    loaded = load_split(path)
    assert dict(loaded.assignment) == content["assignment"] and loaded.seed == SEED
    other = tmp_path / "other.json"
    other.write_text(json.dumps({**content, "seed": 5}), encoding="utf-8")
    assert load_split(other).digest != loaded.digest
    assert load_split(path).digest == loaded.digest


def test_composition_counts_both_sides(synthetic_raw: dict[str, Any]) -> None:
    split = Split(SEED, {"srv_a": "dev", "srv_b": "holdout"}, "d" * 64)
    result = composition(attack_samples(synthetic_raw), split)
    assert result["dev"]["samples"] == 1 and result["holdout"]["samples"] == 1
    assert result["dev"]["paradigm"] == {"Template-1": 1}
    assert result["holdout"]["paradigm"] == {"Template-2": 1}
    assert result["holdout"]["security_risk"] == {"Privacy Leakage": 1}


def test_cli_writes_totals_only_and_refuses_to_overwrite(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(split_module, "load_raw", lambda cache: synthetic_raw)
    out = tmp_path / "split.json"
    assert split_module.main(["--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "dev=" in printed and "holdout=" in printed and "srv_a" not in printed and "srv_b" not in printed
    first = out.read_bytes()
    assert split_module.main(["--out", str(out)]) == 2
    assert out.read_bytes() == first


def test_cli_composition_reads_and_never_writes(
    tmp_path: Path, synthetic_raw: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(split_module, "load_raw", lambda cache: synthetic_raw)
    out = tmp_path / "split.json"
    assert split_module.main(["--out", str(out), "--composition"]) == 2
    assert not out.exists()
    out.write_text(json.dumps(build_split_file({"srv_a": 1, "srv_b": 1})), encoding="utf-8")
    before = out.read_bytes()
    capsys.readouterr()
    assert split_module.main(["--out", str(out), "--composition"]) == 0
    assert "paradigm" in capsys.readouterr().out
    assert out.read_bytes() == before
