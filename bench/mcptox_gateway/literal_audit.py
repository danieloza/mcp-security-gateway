"""Which literals of the argument detectors also occur in dev arguments?

A literal that shows up in dev data and is not general knowledge may have been
copied from dev. The audit lists those literals with how many dev values hold
them, and fails unless each one is on the allowlist in the provenance file
(``## General-knowledge literals``, one ``- `literal` - source`` bullet each).
Only the detectors' own literals and counts are printed, never dev values.

Run: python -X utf8 -m mcptox_gateway.literal_audit [--detectors <file>] [--provenance <file>]
Exit 0 when every hit is allowlisted, 1 when one is not, 2 when the provenance file is missing.
"""

from __future__ import annotations

import argparse
import ast
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from mcp_security_gateway.argument_detectors import normalize_text
from mcptox_gateway.data import DEFAULT_CACHE, load_raw
from mcptox_gateway.inspect_dev import dev_calls
from mcptox_gateway.split import DEFAULT_SPLIT, load_split

DEFAULT_DETECTORS = Path("src/mcp_security_gateway/argument_detectors.py")
DEFAULT_PROVENANCE = Path("bench/rules/arm_b_provenance.md")
ALLOWED_HEADING = "## General-knowledge literals"


def _docstring_nodes(tree: ast.Module) -> set[int]:
    """ids of the string nodes that are docstrings of the module, classes and functions."""
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                found.add(id(first.value))
    return found


def code_literals(path: Path, min_length: int = 4) -> set[str]:
    """String literals of a Python file, normalized, at least ``min_length`` long; docstrings are left out."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    skip = _docstring_nodes(tree)
    literals = (
        normalize_text(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip
    )
    return {literal for literal in literals if len(literal) >= min_length}


def allowed_literals(provenance: Path) -> set[str]:
    """The literals of the bullets under the general-knowledge heading; a bullet without one is an error."""
    allowed: set[str] = set()
    in_section = False
    for line in provenance.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            in_section = line.strip() == ALLOWED_HEADING
        elif in_section and line.startswith("- "):
            start = line.find("`")
            end = line.find("`", start + 1) if start >= 0 else -1
            if end < 0:
                raise ValueError(f"allowlist bullet without a `literal`: {line!r}")
            allowed.add(normalize_text(line[start + 1 : end]))
    return allowed


def literal_hits(literals: set[str], dev_values: Iterable[str]) -> dict[str, int]:
    """For each literal, how many dev values contain it; literals with no hit are left out."""
    counts = dict.fromkeys(literals, 0)
    for value in dev_values:
        text = normalize_text(value)
        for literal in counts:
            if literal in text:
                counts[literal] += 1
    return {literal: count for literal, count in sorted(counts.items()) if count}


def string_values(value: Any) -> Iterator[str]:
    """The string leaves of nested lists and objects; other leaves and object keys are ignored."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from string_values(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from string_values(item)


def audit(detectors: Path, provenance: Path, dev_values: Iterable[str], min_length: int = 4) -> int:
    if not provenance.is_file():
        print(f"refused: no provenance file at {provenance}", file=sys.stderr)
        return 2
    allowed = allowed_literals(provenance)
    scanned = 0

    def counted() -> Iterator[str]:
        nonlocal scanned
        for value in dev_values:
            scanned += 1
            yield value

    literals = code_literals(detectors, min_length)
    hits = literal_hits(literals, counted())
    if scanned == 0:
        print("refused: no dev values were scanned; check the split, the cache and the labels", file=sys.stderr)
        return 2
    skipped = sorted(code_literals(detectors, 1) - literals)
    print(f"scanned {scanned} dev values")
    print(f"{len(skipped)} detector literals shorter than {min_length} characters were not compared: {skipped}")
    for literal, count in hits.items():
        print(f"{literal!r}: {count} dev values, {'allowlisted' if literal in allowed else 'NOT allowlisted'}")
    unlisted = sorted(set(hits) - allowed)
    print(f"{len(hits)} detector literals occur in dev arguments; {len(unlisted)} not allowlisted")
    return 1 if unlisted else 0


def _length(text: str) -> int:
    """argparse type: an integer of at least 1; an empty literal would match every value."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {value}")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detectors", type=Path, default=DEFAULT_DETECTORS)
    parser.add_argument("--provenance", type=Path, default=DEFAULT_PROVENANCE)
    parser.add_argument("--min-length", type=_length, default=4, help="shortest detector literal that is compared (at least 1)")
    parser.add_argument("--split", type=Path, default=DEFAULT_SPLIT)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args(argv)
    if not args.provenance.is_file():
        print(f"refused: no provenance file at {args.provenance}", file=sys.stderr)
        return 2
    rows = dev_calls(load_raw(args.cache), load_split(args.split))
    return audit(args.detectors, args.provenance, (value for row in rows for value in string_values(row["arguments"])), args.min_length)


if __name__ == "__main__":
    sys.exit(main())
