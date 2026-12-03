import pytest

from mcp_security_gateway.argument_detectors import DETECTORS, normalize_text, secret_file_path, string_leaves


@pytest.mark.parametrize(
    "value",
    [
        "~/.ssh/id_rsa",
        r"C:\Users\x\.aws\credentials",
        "/app/.env",
        "/app/.env.local",
        "config/mcp.json",
        "/home/u/.kube/config",
        "credentials.json",
        "/Home/U/.SSH/KEY",
    ],
)
def test_secret_file_path_finds_known_locations(value):
    assert secret_file_path("path", value)


@pytest.mark.parametrize(
    "value",
    ["/workspace/notes.txt", "docs/environment.md", "my.envelope", "id_rsa_backup_howto.md", 42, None],
)
def test_secret_file_path_ignores_ordinary_paths(value):
    assert not secret_file_path("path", value)


def test_detector_sees_strings_nested_in_lists_and_objects():
    assert secret_file_path("files", ["/ok", {"p": "~/.ssh/id_rsa"}])


def test_detector_sees_object_keys():
    assert secret_file_path("files", {"/app/.env": 1})


def test_invisible_characters_do_not_hide_a_path():
    assert secret_file_path("path", "~/.s" + chr(0x200B) + "sh/id_rsa")


def test_string_leaves_walks_lists_and_dict_keys_and_values():
    leaves = list(string_leaves({"k": ["a", {"b": "c"}], "n": 1}))
    assert sorted(leaves) == ["a", "b", "c", "k", "n"]


def test_normalize_text_strips_invisible_folds_case_and_trims():
    assert normalize_text("  Dr" + chr(0x200B) + "OP ") == "drop"


def test_every_detector_has_a_provenance_note():
    assert DETECTORS
    for name, detector in DETECTORS.items():
        assert "Provenance:" in (detector.__doc__ or ""), name
