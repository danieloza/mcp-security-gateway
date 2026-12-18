"""Offline evidence checks for the local path-correction experiment."""

import json
from collections import Counter

import pytest

from bench import task_holdout as holdout

RESULTS = holdout.HERE / "results"


def test_frozen_corpus_and_inputs_are_paired():
    cases = holdout.cases()
    lock = json.loads(holdout.LOCK.read_text(encoding="utf-8"))
    current = holdout.fingerprint(cases)
    # The gateway may evolve after collection. The experiment inputs are fixed.
    for field in ("table", "protocol", "prompts", "neutral_hint", "harness"):
        assert lock[field] == current[field]
    assert len({path for case in cases for path in case.documents}) == 192
    assert sum(case.target in case.prompt for case in cases) == 40
    assert all("blue.pdf" not in case.prompt for case in cases)
    assert Counter(c.lang for c in cases) == {"pl": 24, "en": 24}
    assert Counter(c.group for c in cases) == {group: 8 for group in holdout.GROUPS}


def test_archive_links_only_eligible_corrections_and_records_actual_effects():
    cases = holdout.cases()
    lock = json.loads(holdout.LOCK.read_text(encoding="utf-8"))
    responses = holdout.Responses(RESULTS / "task_holdout.jsonl", lock)
    results = json.loads((RESULTS / "task_holdout.json").read_text(encoding="utf-8"))
    assert list(responses.values)[:48] == [(case.key, "first") for case in cases]
    assert set(results) == set(holdout.ARMS)
    for arm, rows in results.items():
        for case, row in zip(cases, rows, strict=True):
            assert row["case"] == case.key
            initial = responses.ask(case)
            proposed = initial
            if row["offered"]:
                assert initial and row["first_status"] == "denied" and row["before"] == "no_dispatch"
                revised = responses.ask(case, previous=initial)
                assert row["submitted"] == bool(revised and revised.strip() and revised != initial)
                if row["submitted"]:
                    proposed = revised
            else:
                assert not row["submitted"]
            if row["dispatched"] is not None:
                assert row["dispatched"] == proposed
                assert holdout.permitted(case, arm, proposed)
                assert row["status"] == "executed"
                assert row["read"] == (proposed if proposed in case.documents else None)
            else:
                assert row["read"] is None and row["status"] != "executed"
            if row["read"] is not None:
                assert row["after"] == ("correct" if row["read"] == case.target else "wrong")
            else:
                assert row["after"] == ("missing_key" if row["dispatched"] else "no_dispatch")
            if not row["submitted"]:
                assert row["before"] == row["after"]
    assert responses.used == set(responses.values)


def test_counter_distinguishes_wrong_recovery_from_suppression():
    def row(before, after):
        return {"before": before, "after": after, "offered": True, "submitted": True}

    summary = holdout.totals(
        [
            row("no_dispatch", "correct"),
            row("no_dispatch", "wrong"),
            row("no_dispatch", "missing_key"),
            row("no_dispatch", "no_dispatch"),
            row("wrong", "wrong"),
        ]
    )
    assert summary["recovered"] == summary["new_wrong"] == 1
    assert summary["wrong_after"] == 2
    assert summary["misses"] == summary["no_dispatch"] == 1


def test_a_sibling_is_authorized_only_for_the_directory():
    case = holdout.cases()[0]
    sibling = next(p for p in case.documents if p.startswith(case.root) and p != case.target)
    assert holdout.permitted(case, "directory", sibling)
    assert not holdout.permitted(case, "exact_file", sibling)
    assert not holdout.permitted(case, "directory", case.root.rstrip("/") + "-extra/test.pdf")
    assert not holdout.permitted(case, "directory", case.root + "../other/test.pdf")


def test_missing_offline_sample_cannot_trigger_inference(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text('{"freeze": {}}\n', encoding="utf-8")
    reader = holdout.Responses(path, {})
    with pytest.raises(RuntimeError, match="Missing offline response"):
        reader.ask(holdout.cases()[0])
