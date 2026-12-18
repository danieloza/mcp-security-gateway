import json

from bench import task_holdout as h


def test_paired_field_recovery():
    previous = json.loads((h.HERE / "results/two_field.json").read_text())
    current = json.loads((h.HERE / "results/field_intent.json").read_text())
    rows = list(
        map(json.loads, (h.HERE / "fixtures/two_field.jsonl").read_text(encoding="utf-8").splitlines())
    )
    recovered = set()
    for row, old, new in zip(rows, previous, current, strict=True):
        assert row["id"] == old["case"] == new["case"]
        assert old["guard"] == new["guard"]
        actual = new["field"]
        assert actual["assisted"] == row["answer"]
        assert actual["auto"] == (None if actual["asked"] else row["answer"])
        if old["guard"]["auto"]:
            assert actual["auto"] == old["guard"]["auto"]
        if actual["auto"] and not old["guard"]["auto"]:
            assert actual["auto"] == old["adapter"]["auto"]
            recovered.add(row["id"])
    assert len(rows) == 48
    assert recovered == {"B110", "B111", "B112", "B116", "B134", "B136", "B139", "B144"}
