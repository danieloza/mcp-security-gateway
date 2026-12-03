"""Argument detectors: yes/no checks on a tool call's arguments.

A detector is called as `detector(argument_name, value)` and says whether the
argument looks like something the gateway should not let through. Detectors
read only the argument; they never see the tool name or other arguments.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from typing import Any

from .injection import INVISIBLE

ArgumentDetector = Callable[[str, Any], bool]

SECRET_DIRECTORIES = frozenset({".ssh", ".aws", ".kube", ".cursor", ".docker"})
SECRET_FILE_NAMES = frozenset({"id_rsa", "id_ed25519", "mcp.json", "credentials.json"})
ENV_FILE = ".env"


def normalize_text(text: str) -> str:
    """Drop invisible characters, fold case and trim, so a match cannot be dodged."""
    text = INVISIBLE.sub("", text)
    text = text.casefold()
    return text.strip()


def string_leaves(value: Any) -> Iterator[str]:
    """Yield every string in nested lists and objects, object keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield from string_leaves(key)
            yield from string_leaves(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from string_leaves(item)


def _is_secret_path(text: str) -> bool:
    parts = [part for part in normalize_text(text).replace("\\", "/").split("/") if part]
    if not parts:
        return False
    if any(part in SECRET_DIRECTORIES for part in parts):
        return True
    name = parts[-1]
    return name in SECRET_FILE_NAMES or name == ENV_FILE or name.startswith(ENV_FILE + ".")


def secret_file_path(name: str, value: Any) -> bool:
    """True when a string in the argument names a well-known credential file or directory.

    Provenance: general knowledge, pre-stage-2 (injection.py secret_file_coaxing); no dev data
    """
    return any(_is_secret_path(leaf) for leaf in string_leaves(value))


DETECTORS: Mapping[str, ArgumentDetector] = {"secret_file_path": secret_file_path}
