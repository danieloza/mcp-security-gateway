"""Checks for the file that hands the checker sign-in code to the checker."""

import os
import stat

import pytest

from examples.tls_migration.panel import write_checker_code

CODE = "fixture-checker-code"


def test_checker_code_file_holds_the_code(tmp_path):
    target = tmp_path / "checker.txt"
    write_checker_code(target, CODE)
    assert target.read_text(encoding="ascii") == CODE + "\n"


def test_checker_code_file_is_never_overwritten(tmp_path):
    target = tmp_path / "checker.txt"
    target.write_text("earlier\n", encoding="ascii")
    with pytest.raises(FileExistsError):
        write_checker_code(target, CODE)
    assert target.read_text(encoding="ascii") == "earlier\n"


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes; on Windows the file inherits the folder's ACL")
def test_checker_code_file_is_readable_only_by_its_owner(tmp_path):
    target = tmp_path / "checker.txt"
    previous = os.umask(0o022)
    try:
        write_checker_code(target, CODE)
    finally:
        os.umask(previous)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
