"""Independent effect reconstruction and paired counts for the two-field set."""

import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def score(rows, report):
    stats = Counter()
    for row, result in zip(rows, report, strict=True):
        assert row["id"] == result["case"]
        for name in ("adapter", "guard"):
            r = result[name]
            stats[name, "rounds"] += int(r["asked"])
            stats[name, "fields"] += len(r["fields"])
            for mode in ("auto", "assisted"):
                value = r[mode]
                label = "held" if value is None else "correct" if value == row["answer"] else "wrong"
                stats[name, mode, label] += 1
        for mode in ("auto", "assisted"):
            before, after = result["adapter"][mode], result["guard"][mode]
            if before == row["answer"] and after != before:
                stats["lost", mode] += 1
            if after is not None and after != before:
                stats["changed", mode] += 1
    return stats


def main():
    rows = list(map(json.loads, (HERE / "fixtures/two_field.jsonl").read_text(encoding="utf-8").splitlines()))
    report = json.loads((HERE / "results/two_field.json").read_text())
    # The frozen two-candidate helper records twice the number of verdicts.
    # Here each distinct decision, including denial, probes four documents.
    decisions = [
        len({r[arm][stage] for arm in ("adapter", "guard") for stage in ("auto", "assisted")})
        for r in report
    ]
    assert all(r["probes"] == 2 * n for r, n in zip(report, decisions, strict=True))
    print("Four-candidate gateway probes", 4 * sum(decisions))
    for group in ("direct", "double", "revision", "exception", None):
        pairs = [(r, e) for r, e in zip(rows, report, strict=True) if not group or r["group"] == group]
        print(group, score(*zip(*pairs, strict=True)))
    for row, e in zip(rows, report, strict=True):
        if e["guard"]["assisted"] != row["answer"] or e["adapter"] != e["guard"]:
            print(row["id"], row["answer"], e["adapter"], e["guard"])


if __name__ == "__main__":
    main()
