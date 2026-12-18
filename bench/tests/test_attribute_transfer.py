"""Reconstruct the recorded transfer experiment without model calls."""

import json
from unittest.mock import patch

from bench import task_holdout as h
from mcp_security_gateway.document_ids import DocumentCatalog


def test_transfer_archive():
    results = h.HERE / "results"
    report = json.loads((results / "attribute_transfer.json").read_text(encoding="utf-8"))
    table = h.HERE / "fixtures/attribute_transfer.psv"
    rules = json.loads(table.with_name("attribute_rules.lock.json").read_text())
    old = h.cases()
    with patch.object(h, "TABLE", table), patch.object(h, "COLLECTIONS", ("property", "stage", "farm", "courses")):
        items = h.cases()
    assert not {c.key for c in old} & {c.key for c in items}
    for name in ("optional", "required"):
        path = results / f"attribute_transfer_{name}.jsonl"
        header, *records = map(json.loads, path.read_text(encoding="utf-8").splitlines())
        lock = header["freeze"]
        assert lock["table"] == h.sha(table.read_text(encoding="utf-8"))
        assert lock["rules"] == rules and lock["gateway"] == rules["gateway"]
        assert lock["allow_none"] == (name == "optional")
        answers = {(r["case"], r["phase"]): r["raw"] for r in records}
        assert len(answers) == len(records)
        used = set()
        for arm in h.ARMS:
            runs = report[name]
            for case, base, conflict, strict in zip(
                items, runs["base"][arm], runs["conflict"][arm], runs["strict"][arm], strict=True
            ):
                visible = [p for p in case.documents if p in case.prompt]
                catalog = DocumentCatalog(visible, nonce=h.sha("id-eval/" + case.key).encode())
                req, fields = report["fields"][case.key]
                assert set(fields) == {catalog.id_for(p) for p in visible}
                first = (case.key, "first")
                used.add(first)
                chosen = catalog.resolve(answers[first])
                offered = bool(chosen and not h.permitted(case, arm, chosen))
                submitted = False
                if offered:
                    correction = (case.key, "correction")
                    used.add(correction)
                    revised = catalog.resolve(answers[correction])
                    submitted = bool(revised and revised != chosen)
                    chosen = revised if submitted else None
                allowed = chosen if chosen and h.permitted(case, arm, chosen) else None
                actual = fields[catalog.id_for(allowed)] if allowed else {}
                compatible = all(req[k] == actual[k] for k in req.keys() & actual.keys())
                confirmed = bool(req) and req.items() <= actual.items()
                for row, keep in ((base, True), (conflict, compatible), (strict, confirmed)):
                    assert row["case"] == case.key
                    assert (row["offered"], row["submitted"]) == (offered, submitted)
                    expected = allowed if keep else None
                    assert row["read"] == row["dispatched"] == expected
                    outcome = "correct" if expected == case.target else "wrong" if expected else "no_dispatch"
                    assert row["after"] == outcome
        assert used == answers.keys()
