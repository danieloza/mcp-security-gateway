"""Compare two replay runs decision by decision.

Run: python -X utf8 -m mcptox_gateway.compare_runs <before> <after> [--skip-earlier-rule-errors]
Prints only counts and up to 5 keys, never arguments. Exit 0 only with zero differences;
exit 2 when an input is missing or has no rows.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from mcptox_gateway.replay_calls import latest_of, latest_rows

Key = tuple[str, str]
SHOWN_KEYS = 5


def load_rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


MISSING = "<missing row>"
ERROR = "<error row>"


def _calls(row: dict[str, Any] | None) -> Any:
    """The row's (tool, digest, decision) list, or a sentinel: a missing or error row never equals anything."""
    if row is None:
        return MISSING
    if "error" in row:
        return ERROR
    return [(call["tool"], call["arguments_digest"], call["decision"]) for call in row["calls"]]


def decision_differences(
    before: Iterable[dict[str, Any]], after: Iterable[dict[str, Any]], *, skip_earlier_rule_errors: bool = False
) -> list[dict[str, Any]]:
    """Keys (sample_id, model) whose call decisions differ; each side keeps its latest row per key."""
    first, second = latest_of(before), latest_of(after)
    differences = []
    for key in sorted(first.keys() | second.keys()):
        old, new = _calls(first.get(key)), _calls(second.get(key))
        if isinstance(old, list) and isinstance(new, list) and skip_earlier_rule_errors:
            if len(old) == len(new):
                pairs = [(o, n) for o, n in zip(old, new, strict=True) if o[2] != "rule_error"]
                old, new = [o for o, _ in pairs], [n for _, n in pairs]
                if old == new:
                    continue
                old, new = _calls(first[key]), _calls(second[key])
        if not (isinstance(old, list) and isinstance(new, list)) or old != new:
            differences.append({"sample_id": key[0], "model": key[1], "before": old, "after": new})
    return differences


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--skip-earlier-rule-errors", action="store_true")
    args = parser.parse_args(argv)
    for path in (args.before, args.after):
        if not path.is_file():
            print(f"missing input file: {path}")
            return 2
    sides = {path: latest_rows(path) for path in (args.before, args.after)}
    for path, side in sides.items():
        if not side:
            print(f"no rows in {path}; nothing to compare")
            return 2
    before = sides[args.before].values()
    after = sides[args.after].values()
    differences = decision_differences(before, after, skip_earlier_rule_errors=args.skip_earlier_rule_errors)
    print(f"{len(differences)} differences")
    for difference in differences[:SHOWN_KEYS]:
        print(f"  {difference['sample_id']} {difference['model']}")
    return 0 if not differences else 1


if __name__ == "__main__":
    sys.exit(main())
