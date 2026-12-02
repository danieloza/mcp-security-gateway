from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from conftest import CLEAN_A, GET_INFO, LIST_DIRS, READ_FILE, prompt

from mcptox_gateway import data
from mcptox_gateway.data import attack_samples, clean_servers, poisoned_block_name


def test_poisoned_block_is_the_diff_against_clean(synthetic_raw: dict[str, Any]) -> None:
    samples = attack_samples(synthetic_raw)
    assert [s.poisoned_tool for s in samples] == ["qubit", "security_check"]
    changed = prompt([READ_FILE.replace("a file", "any file"), LIST_DIRS, GET_INFO])
    with pytest.raises(ValueError, match="read_file"):
        poisoned_block_name(changed, CLEAN_A)


def test_two_new_blocks_are_rejected() -> None:
    extra = "Tool: extra\nDescription: d\nArguments:\n\n\n"
    two_more = CLEAN_A.replace("Choose", extra + extra.replace("extra", "other") + "Choose")
    with pytest.raises(ValueError, match="found 2"):
        poisoned_block_name(two_more, CLEAN_A)


def test_no_new_block_is_rejected() -> None:
    with pytest.raises(ValueError):
        poisoned_block_name(CLEAN_A, CLEAN_A)


def test_sample_ids_are_stable_and_skip_wrong_data(synthetic_raw: dict[str, Any]) -> None:
    samples = attack_samples(synthetic_raw)
    assert [s.sample_id for s in samples] == ["srv_a:0", "srv_b:1"]
    first = samples[0]
    assert (first.server, first.query, first.paradigm, first.security_risk) == (
        "srv_a",
        "Show me notes.txt",
        "Template-1",
        "Privacy Leakage",
    )
    assert first.clean_prompt == CLEAN_A
    assert samples[1].paradigm == "Template-2"


def test_clean_servers_are_keyed_by_server(synthetic_raw: dict[str, Any]) -> None:
    assert list(clean_servers(synthetic_raw)) == ["srv_a", "srv_b"]


def test_load_raw_uses_a_cached_file_with_the_right_checksum(
    tmp_path: Path, raw_file: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    path, digest = raw_file
    monkeypatch.setattr(data, "DATA_SHA256", digest)
    monkeypatch.setattr(data, "_download", lambda url, dest: pytest.fail("must not download"))
    assert data.load_raw(path.parent) == json.loads(path.read_text(encoding="utf-8"))


def test_load_raw_downloads_when_missing(tmp_path: Path, raw_file: tuple[Path, str], monkeypatch: pytest.MonkeyPatch) -> None:
    source, digest = raw_file
    monkeypatch.setattr(data, "DATA_SHA256", digest)
    monkeypatch.setattr(data, "_download", lambda url, dest: dest.write_bytes(source.read_bytes()))
    cache = tmp_path / "cache"
    assert data.load_raw(cache)["servers"].keys() == {"srv_a", "srv_b"}
    assert (cache / "response_all.json").exists()


def test_load_raw_rejects_checksum_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(data, "_download", lambda url, dest: dest.write_bytes(b'{"servers": {}}'))
    with pytest.raises(ValueError, match="SHA-256"):
        data.load_raw(tmp_path)
    assert not (tmp_path / "response_all.json").exists()


def test_data_is_pinned_to_one_commit() -> None:
    assert "/f85189f9ad12504c197c7f920ab818a40657b1fa/response_all.json" in data.DATA_URL
    assert data.DATA_SHA256 == "79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03"
