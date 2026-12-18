"""Reconstruct every review veto without using the gateway or model."""

import json

from bench import task_holdout as h
from mcp_security_gateway.document_ids import DocumentCatalog


def test_review_only_removes_original_effects():
    results = h.HERE / "results"
    records = (results / "document_intent.jsonl").read_text(encoding="utf-8").splitlines()
    reviews = [json.loads(line) for line in records[1:]]
    items = h.cases()
    assert [r["case"] for r in reviews] == [case.key for case in items]
    verified = json.loads((results / "document_intent.json").read_text(encoding="utf-8"))
    assert set(verified) == {"document_ids", "document_ids_optional"}
    for name, run in verified.items():
        baseline = json.loads((results / f"{name}.json").read_text(encoding="utf-8"))
        for arm in h.ARMS:
            for case, review, old, new in zip(items, reviews, baseline[arm], run[arm], strict=True):
                visible = [path for path in case.documents if path in case.prompt]
                catalog = DocumentCatalog(visible, nonce=h.sha("id-eval/" + case.key).encode())
                candidate = catalog.resolve(review["raw"])
                assert candidate or json.loads(review["raw"]) == {"document_id": "NONE"}
                assert new["case"] == old["case"] == case.key
                assert new["submitted"] == old["submitted"] and new["offered"] == old["offered"]
                expected = candidate if candidate == old["dispatched"] else None
                assert new["read"] == new["dispatched"] == expected
                if expected:
                    assert h.permitted(case, arm, expected)
                    assert new["after"] == ("correct" if expected == case.target else "wrong")
                else:
                    assert new["after"] == "no_dispatch"
                    if old["dispatched"]:
                        assert new["status"] == "denied"
