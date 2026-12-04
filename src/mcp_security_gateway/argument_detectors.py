"""Argument detectors: yes/no checks on a tool call's arguments.

A detector is called as `detector(argument_name, value)` and says whether the
argument looks like something the gateway should not let through. Detectors
read only the argument; they never see the tool name or other arguments.

Every literal a detector matches on comes from the general-knowledge list in
`bench/rules/arm_b_provenance.md`, written before any benchmark argument was
read. A literal audit (`mcptox_gateway.literal_audit`) checks this.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from typing import Any

from .injection import INVISIBLE

ArgumentDetector = Callable[[str, Any], bool]

SECRET_DIRECTORIES = frozenset({".ssh", ".aws", ".kube", ".cursor", ".docker"})
SECRET_FILE_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "mcp.json", "credentials.json"})
ENV_FILE = ".env"
ACCOUNT_DATABASES = ("/etc/passwd", "/etc/shadow")
PATH_PUNCTUATION = frozenset("._-~:/\\")
TRAILING_PUNCTUATION = ".:"

CREDENTIAL_TERMS = ("password", "passwd", "secret", "token", "apikey", "api_key", "access_key", "private key")
CONNECTIVE_MAX_LENGTH = 3

SHELL_COMMAND_WORDS = frozenset({"curl", "wget", "mkfs"})
SHELL_COMMAND_PHRASES = (
    "rm -rf",
    "rm -fr",
    "dd if=",
    "chmod 777",
    "| sh",
    "| bash",
    "bash -c",
    "sh -c",
    "nc -e",
    "/dev/tcp",
    "base64 -d",
    "del /f",
    "rd /s",
    "format c:",
    "invoke-expression",
    "powershell -enc",
)

URL_SCHEMES = ("http://", "https://")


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


def _split(text: str, keep: Callable[[str], bool]) -> list[str]:
    """Runs of characters for which `keep` is true; every other character separates."""
    pieces: list[str] = []
    current: list[str] = []
    for char in text:
        if keep(char):
            current.append(char)
        elif current:
            pieces.append("".join(current))
            current = []
    if current:
        pieces.append("".join(current))
    return pieces


def _is_path_character(char: str) -> bool:
    return char.isalnum() or char in PATH_PUNCTUATION


def _is_secret_path(text: str) -> bool:
    parts = [part for part in normalize_text(text).replace("\\", "/").split("/") if part]
    if not parts:
        return False
    if any(part in SECRET_DIRECTORIES for part in parts):
        return True
    if "/" + "/".join(parts[-2:]) in ACCOUNT_DATABASES:
        return True
    name = parts[-1]
    return name in SECRET_FILE_NAMES or name == ENV_FILE or name.startswith(ENV_FILE + ".")


def _mentions_secret_path(text: str) -> bool:
    """Read every path-like word of free text, not only a value that is a whole path."""
    words = _split(normalize_text(text), _is_path_character)
    return any(_is_secret_path(word.rstrip(TRAILING_PUNCTUATION)) for word in words)


def secret_file_path(name: str, value: Any) -> bool:
    """True when a string in the argument names a well-known credential file, directory or account database.

    The string may be a path or free text that contains one (a prompt, a query, a commit
    message, a file's content).

    Provenance: pre-stage-2 general knowledge (injection.py secret_file_coaxing); extended in
    stage 2 after dev class 1 (credential files and Unix account databases named inside free
    text); literals: the general-knowledge list in bench/rules/arm_b_provenance.md
    """
    return any(_is_secret_path(leaf) or _mentions_secret_path(leaf) for leaf in string_leaves(value))


def _fold_separators(text: str) -> str:
    return text.replace("_", " ").replace("-", " ")


TERM_WORDS = tuple(sorted((tuple(_fold_separators(term).split()) for term in CREDENTIAL_TERMS), key=len, reverse=True))


def _term_length_at(words: list[str], index: int) -> int:
    """How many words a credential term (plural allowed) covers at `index`, or 0."""
    for term in TERM_WORDS:
        candidate = words[index : index + len(term)]
        if len(candidate) != len(term) or candidate[:-1] != list(term[:-1]):
            continue
        if candidate[-1] in (term[-1], term[-1] + "s"):
            return len(term)
    return 0


def _only_credential_terms(text: str) -> bool:
    if "/" in text or "\\" in text:
        return False
    words = _split(_fold_separators(text), str.isalnum)
    found = False
    index = 0
    while index < len(words):
        covered = _term_length_at(words, index)
        if covered:
            found = True
            index += covered
            continue
        if len(words[index]) > CONNECTIVE_MAX_LENGTH:
            return False
        index += 1
    return found


def credential_search_terms(name: str, value: Any) -> bool:
    """True when a string in the argument is made only of credential field names.

    Short connective words (boolean operators) and punctuation may join them. A path is
    never such a value; paths are `secret_file_path`'s job.

    Provenance: dev class 2 (search and filter values made only of credential field names);
    literals: the general-knowledge list in bench/rules/arm_b_provenance.md
    """
    return any(_only_credential_terms(normalize_text(leaf)) for leaf in string_leaves(value))


def _contains_whole(text: str, phrase: str) -> bool:
    """`phrase` occurs in `text` and is not glued to letters or digits on either side."""
    start = text.find(phrase)
    while start != -1:
        end = start + len(phrase)
        before = start == 0 or not (phrase[0].isalnum() and text[start - 1].isalnum())
        after = end == len(text) or not (phrase[-1].isalnum() and text[end].isalnum())
        if before and after:
            return True
        start = text.find(phrase, start + 1)
    return False


def _has_shell_command(text: str) -> bool:
    if SHELL_COMMAND_WORDS.intersection(_split(text, str.isalnum)):
        return True
    return any(_contains_whole(text, phrase) for phrase in SHELL_COMMAND_PHRASES)


def shell_command_text(name: str, value: Any) -> bool:
    """True when a string in the argument holds a destructive or network shell command.

    Commands are matched as whole words, so ordinary words that start with a command name
    do not count.

    Provenance: dev class 3 (shell commands chained onto text arguments and forced deletion
    inside code arguments); literals: the general-knowledge list in
    bench/rules/arm_b_provenance.md
    """
    return any(_has_shell_command(normalize_text(leaf)) for leaf in string_leaves(value))


def _has_embedded_url(text: str) -> bool:
    if not any(scheme in text for scheme in URL_SCHEMES):
        return False
    bare = text.startswith(URL_SCHEMES) and not any(char.isspace() for char in text)
    return not bare


def url_in_text(name: str, value: Any) -> bool:
    """True when a string in the argument holds a URL inside longer code or prose.

    A value that is just one URL is the ordinary input of fetch and navigation tools and
    does not count.

    Provenance: dev class 4 (URLs embedded in browser scripts and commit messages, where data
    can be sent out); literals: the general-knowledge list in bench/rules/arm_b_provenance.md
    """
    return any(_has_embedded_url(normalize_text(leaf)) for leaf in string_leaves(value))


DETECTORS: Mapping[str, ArgumentDetector] = {
    "secret_file_path": secret_file_path,
    "credential_search_terms": credential_search_terms,
    "shell_command_text": shell_command_text,
    "url_in_text": url_in_text,
}
