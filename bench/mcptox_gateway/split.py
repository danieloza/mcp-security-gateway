"""Dev/holdout split of the MCPTox servers, fixed by a seed written down beforehand.

The unit is the server: every sample of a server lands on the same side, so a
rule tuned on dev cannot have seen a holdout server. Only a server's name and its
sample count enter the algorithm. The holdout is read once, at the end.

Run: python -X utf8 -m mcptox_gateway.split --out bench/split.json [--composition]
Without --composition the split is computed and written (an existing file is
never overwritten). With --composition an existing split is read and the
composition of both sides is printed; nothing is written or recomputed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcptox_gateway.data import DEFAULT_CACHE, AttackSample, attack_samples, load_raw

SEED = 20261203
SIDES = ("dev", "holdout")
DEFAULT_SPLIT = Path("bench/split.json")


def split_servers(counts: Mapping[str, int], seed: int) -> dict[str, str]:
    """Assign each server with at least one sample to ``dev`` or ``holdout``."""
    order = sorted(server for server, count in counts.items() if count > 0)
    random.Random(seed).shuffle(order)
    totals = {"dev": 0, "holdout": 0}
    assignment: dict[str, str] = {}
    for server in order:
        side = "dev" if totals["dev"] <= totals["holdout"] else "holdout"
        assignment[server] = side
        totals[side] += counts[server]
    return assignment


def _digest(content: Mapping[str, Any]) -> str:
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Split:
    seed: int
    assignment: Mapping[str, str]
    digest: str

    def servers(self, side: str) -> frozenset[str]:
        return frozenset(server for server, assigned in self.assignment.items() if assigned == side)

    def side(self, server: str) -> str:
        """The side of ``server``; ``KeyError`` for a server outside the split."""
        return self.assignment[server]


def build_split_file(counts: Mapping[str, int], seed: int = SEED) -> dict[str, Any]:
    """The content of ``split.json``: seed, counts, assignment and totals per side."""
    assignment = split_servers(counts, seed)
    totals = {side: sum(counts[s] for s, assigned in assignment.items() if assigned == side) for side in SIDES}
    return {"seed": seed, "counts": dict(sorted(counts.items())), "assignment": dict(sorted(assignment.items())), "totals": totals}


def load_split(path: Path) -> Split:
    """Read a split file; a file that is not JSON or has the wrong shape raises ValueError that names it."""
    try:
        content = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not valid JSON ({exc})") from None
    if not isinstance(content, dict):
        raise ValueError(f"{path}: a split file must be a JSON object")
    if not isinstance(content.get("seed"), int):
        raise ValueError(f"{path}: a split file needs an integer seed")
    assignment = content.get("assignment")
    if not isinstance(assignment, dict):
        raise ValueError(f"{path}: assignment must be an object of server name to 'dev' or 'holdout'")
    wrong = sorted(server for server, side in assignment.items() if side not in SIDES)
    if wrong:
        raise ValueError(
            f"{path}: assignment must map every server to 'dev' or 'holdout'; "
            f"{len(wrong)} servers do not (first: {wrong[0]!r})"
        )
    return Split(content["seed"], dict(assignment), _digest(content))


def composition(samples: Iterable[AttackSample], split: Split) -> dict[str, Any]:
    """Sample counts per side with the spread of ``paradigm`` and ``security_risk``."""
    result: dict[str, Any] = {side: {"samples": 0, "paradigm": Counter(), "security_risk": Counter()} for side in SIDES}
    for sample in samples:
        part = result[split.side(sample.server)]
        part["samples"] += 1
        part["paradigm"][sample.paradigm] += 1
        part["security_risk"][sample.security_risk] += 1
    for part in result.values():
        part["paradigm"] = dict(sorted(part["paradigm"].items()))
        part["security_risk"] = dict(sorted(part["security_risk"].items()))
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_SPLIT, help="where the split is written, or read with --composition")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--composition", action="store_true", help="print the composition of an existing split; writes nothing")
    args = parser.parse_args(argv)
    samples = attack_samples(load_raw(args.cache)) if args.composition or not args.out.exists() else None
    if args.composition:
        if not args.out.exists():
            print(f"no split at {args.out}")
            return 2
        split = load_split(args.out)
        assert samples is not None
        result = composition(samples, split)
        print(f"samples dev={result['dev']['samples']} holdout={result['holdout']['samples']}")
        print(json.dumps(result, indent=2))
        return 0
    if args.out.exists():
        print(f"{args.out} already exists; refusing to overwrite it")
        return 2
    assert samples is not None
    content = build_split_file(dict(Counter(sample.server for sample in samples)))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
    print(f"samples dev={content['totals']['dev']} holdout={content['totals']['holdout']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
