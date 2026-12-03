from __future__ import annotations

from pathlib import Path

import pytest

from mcptox_gateway.literal_audit import allowed_literals, audit, code_literals, literal_hits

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
