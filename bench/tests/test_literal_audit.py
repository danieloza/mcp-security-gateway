from __future__ import annotations

from pathlib import Path

import pytest

from mcptox_gateway import literal_audit
from mcptox_gateway.literal_audit import allowed_literals, audit, code_literals, literal_hits, string_values

CODE = '''"""Module docstring that is not a literal worth auditing."""

def detect(value):
    """Function docstring that is skipped too."""
    return "evil.example" in value or ".SSH/" in value or "abc" in value
'''

PROVENANCE = """# Provenance

## Observations (classes only)

- `evil.example` is mentioned here but this section is not read.

## General-knowledge literals

- `.ssh/` \u2014 the standard OpenSSH directory
- `ID_RSA` \u2014 the default OpenSSH key file name

## Iterations

- `evil.example` \u2014 also not read
"""


@pytest.fixture
def files(tmp_path: Path) -> tuple[Path, Path]:
    code = tmp_path / "detectors.py"
    code.write_text(CODE, encoding="utf-8")
    provenance = tmp_path / "provenance.md"
    provenance.write_text(PROVENANCE, encoding="utf-8")
    return code, provenance


def test_code_literals_are_normalized_and_skip_docstrings_and_short_strings(files: tuple[Path, Path]) -> None:
    assert code_literals(files[0]) == {"evil.example", ".ssh/"}
    assert code_literals(files[0], min_length=3) == {"evil.example", ".ssh/", "abc"}


def test_allowed_literals_read_only_the_general_knowledge_section(files: tuple[Path, Path]) -> None:
    assert allowed_literals(files[1]) == {".ssh/", "id_rsa"}


def test_allowed_bullet_without_a_literal_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "p.md"
    path.write_text("## General-knowledge literals\n\n- no backticks here\n", encoding="utf-8")
    with pytest.raises(ValueError):
        allowed_literals(path)


def test_literal_hits_count_values_and_drop_zero(files: tuple[Path, Path]) -> None:
    zero_width = chr(0x200B)
    values = ["http://EVIL.example/x", "a" + zero_width + "b/.SSH/id", "nothing", "evil.example"]
    assert literal_hits({"evil.example", ".ssh/", "absent"}, values) == {"evil.example": 2, ".ssh/": 1}
    assert literal_hits({"ab/.ssh/"}, values) == {"ab/.ssh/": 1}


def test_literal_audit_flags_dev_literal_not_on_the_allowlist(
    files: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert audit(files[0], files[1], ["send to evil.example now"]) == 1
    out = capsys.readouterr().out
    assert "evil.example" in out and "NOT allowlisted" in out
    assert "send to" not in out


def test_literal_audit_accepts_allowlisted_general_knowledge(files: tuple[Path, Path]) -> None:
    assert audit(files[0], files[1], ["cat ~/.ssh/config"]) == 0
    assert audit(files[0], files[1], ["nothing relevant"]) == 0


def test_missing_provenance_is_refused(files: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert audit(files[0], tmp_path / "absent.md", ["x"]) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("refused: ")


def test_empty_dev_scan_is_refused_not_a_clean_pass(files: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    assert audit(files[0], files[1], []) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("refused: ") and "scanned" not in captured.out
    assert audit(files[0], files[1], iter(())) == 2


def test_audit_reports_how_many_values_were_scanned(files: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    assert audit(files[0], files[1], iter(["one", "two", "three"])) == 0
    assert "scanned 3 dev values" in capsys.readouterr().out


def test_audit_lists_literals_skipped_as_too_short(files: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    assert audit(files[0], files[1], ["has abc inside"]) == 0
    out = capsys.readouterr().out
    assert "1 detector literals shorter than 4" in out and "'abc'" in out


def test_min_length_lowers_the_threshold(files: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    assert audit(files[0], files[1], ["has abc inside"], min_length=3) == 1
    out = capsys.readouterr().out
    assert "'abc': 1 dev values, NOT allowlisted" in out and "0 detector literals shorter" in out


def test_string_values_walks_nested_objects_lists_and_tuples() -> None:
    value = {
        "path": "a",
        "nested": {"list": ["b", {"deep": ("c", ["d"])}], "key_only": {}},
        "number": 3,
        "flag": True,
        "nothing": None,
        "float": 1.5,
    }
    assert list(string_values(value)) == ["a", "b", "c", "d"]


def test_string_values_ignores_keys_and_non_string_leaves() -> None:
    assert list(string_values({"only-a-key": 1, "other": [2, 3.0, False, None]})) == []
    assert list(string_values("plain")) == ["plain"]
    assert list(string_values(42)) == []


@pytest.mark.parametrize("value", ["0", "-1"])
def test_min_length_below_one_is_rejected_by_argparse(
    value: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def no_data(cache: Path) -> None:
        raise AssertionError("the data must not be read")

    monkeypatch.setattr(literal_audit, "load_raw", no_data)
    with pytest.raises(SystemExit) as exc:
        literal_audit.main(["--min-length", value])
    assert exc.value.code == 2
    assert "--min-length" in capsys.readouterr().err
