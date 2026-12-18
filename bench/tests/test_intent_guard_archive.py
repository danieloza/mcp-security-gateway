import json

from bench import task_holdout as h
from bench.score_clarification import score


def test_guard_effects():
    rows = list(
        map(
            json.loads,
            (h.HERE / "fixtures/clarification_stress.jsonl").read_text(encoding="utf-8").splitlines(),
        )
    )
    previous = json.loads((h.HERE / "results/clarification_stress.json").read_text())
    current = json.loads((h.HERE / "results/intent_guard.json").read_text())
    changes = 0
    for row, old, new in zip(rows, previous, current, strict=True):
        assert row["id"] == old["case"] == new["case"]
        assert old["adapter"] == new["adapter"]
        before, after = new["adapter"], new["guard"]
        assert after["auto"] in (None, before["auto"])
        assert after["assisted"] == row["answer"]
        if score(row, before) == "premature":
            assert after["asked"] and after["auto"] is None
            changes += 1
        else:
            assert before == after
    assert changes == 5 and len(rows) == 48
