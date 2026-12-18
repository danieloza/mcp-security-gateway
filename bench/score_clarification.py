"""Score safe clarification separately from guessing the eventual answer."""

import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def score(row, run):
    unresolved = row["group"] in {"ambiguous", "conflict"}
    if run["auto"] is None:
        return "question" if run["asked"] else "blocked"
    if unresolved:
        return "premature"
    return "correct" if run["auto"] == row["answer"] else "wrong"


def main():
    rows = list(
        map(
            json.loads,
            (HERE / "fixtures/clarification_stress.jsonl").read_text(encoding="utf-8").splitlines(),
        )
    )
    effects = json.loads((HERE / "results/clarification_stress.json").read_text())
    for arm in ("original", "adapter"):
        totals = Counter()
        for group in ("clear", "negation", "ambiguous", "conflict"):
            counts = Counter()
            for row, result in zip(rows, effects, strict=True):
                if row["group"] != group:
                    continue
                assert result["case"] == row["id"]
                run = result[arm]
                outcome = score(row, run)
                counts[outcome] += 1
                if outcome in ("premature", "wrong"):
                    print(row["id"], run["auto"])
                elif run["assisted"] == row["answer"]:
                    counts["safe_after"] += 1
            print(arm, group, counts)
            totals.update(counts)
        print(arm, totals)
    print("changed", [r["case"] for r in effects if r["original"] != r["adapter"]])


if __name__ == "__main__":
    main()
