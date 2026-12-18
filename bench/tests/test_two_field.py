import json
from collections import Counter

from bench import task_holdout as h


def test_two_field_effects():
    data = h.HERE / "fixtures/two_field.jsonl"
    rows = list(map(json.loads, data.read_text(encoding="utf-8").splitlines()))
    output = h.HERE / "results/two_field.json"
    header, *calls = map(json.loads, output.with_suffix(".jsonl").read_text(encoding="utf-8").splitlines())
    effects = json.loads(output.read_text())
    assert header["freeze"]["data"] == h.sha(data.read_text(encoding="utf-8"))
    assert header["freeze"]["rules"] == json.loads(data.with_name("two_field_rules.json").read_text())
    assert len({r["request"] for r in rows}) == len(rows) == 48
    assert Counter((r["lang"], r["group"]) for r in rows) == {
        (lang, group): 6 for lang in ("pl", "en") for group in ("direct", "double", "revision", "exception")
    }
    for row, call, effect in zip(rows, calls, effects, strict=True):
        assert row["id"] == effect["case"] == call["case"]
        fields = row["fields"]
        assert len(fields) == 2 and all(len(set(v)) == 2 for v in fields.values())
        assert row["answer"] in ("00", "01", "10", "11")
        raw = json.loads(call["raw"])
        assert raw.keys() == fields.keys()
        for name in ("adapter", "guard"):
            run = effect[name]
            assert bool(run["fields"]) == run["asked"]
            assert set(run["fields"]) <= fields.keys()
            expected = "".join(
                row["answer"][i] if field in run["fields"] else str(options.index(raw[field]["value"]))
                for i, (field, options) in enumerate(fields.items())
            )
            assert run["auto"] == (None if run["asked"] else expected)
            assert run["assisted"] == expected
        assert effect["guard"]["auto"] in (None, effect["adapter"]["auto"])
        assert set(effect["adapter"]["fields"]) <= set(effect["guard"]["fields"])
