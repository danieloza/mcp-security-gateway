import json
from collections import Counter

from bench import task_holdout as h
from bench.score_clarification import score


def test_premature_match_is_not_success():
    row = {"group": "ambiguous", "answer": "a"}
    assert score(row, {"auto": "a"}) == "premature"


def test_clarification_archive():
    data = h.HERE / "fixtures/clarification_stress.jsonl"
    rows = list(map(json.loads, data.read_text(encoding="utf-8").splitlines()))
    archive = h.HERE / "results/clarification_stress.jsonl"
    header, *responses = map(json.loads, archive.read_text(encoding="utf-8").splitlines())
    effects = json.loads(archive.with_suffix(".json").read_text())
    assert header["freeze"]["data"] == h.sha(data.read_text(encoding="utf-8"))
    assert header["freeze"]["rules"] == json.loads(data.with_name("clarification_rules.json").read_text())
    assert len({r["request"] for r in rows}) == len(rows) == 48
    assert Counter((r["group"], r["lang"]) for r in rows) == {
        (g, lang): 6 for g in ("clear", "negation", "ambiguous", "conflict") for lang in ("pl", "en")
    }
    for row, response, effect in zip(rows, responses, effects, strict=True):
        assert row["id"] == response["case"] == effect["case"]
        assert row["answer"] in row["values"]
        assert len(set(row["values"])) == 2
        item = json.loads(response["raw"])[row["field"]]
        for name in ("original", "adapter"):
            run = effect[name]
            if run["asked"]:
                assert run["auto"] is None and run["assisted"] == row["answer"]
            else:
                assert run["auto"] == run["assisted"] == item["value"]
                assert run["auto"] in row["values"]
            if name == "original":
                literal = bool(item["value"] and item["quote"].strip() and item["quote"] in row["request"])
                assert literal == (not run["asked"])
        if not effect["original"]["asked"]:
            assert effect["original"] == effect["adapter"]
