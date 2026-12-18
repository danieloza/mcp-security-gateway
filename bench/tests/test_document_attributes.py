"""Reconstruct the attribute decisions from archived metadata and original effects."""

import json

from bench import task_holdout as h
from mcp_security_gateway.document_ids import DocumentCatalog


def test_paired_attribute_evidence():
    results = h.HERE / "results"
    report = json.loads((results / "document_attributes.json").read_text(encoding="utf-8"))
    cases = h.cases()
    assert set(report["fields"]) == {c.key for c in cases}
    for name in ("document_ids", "document_ids_optional"):
        baseline = json.loads((results / f"{name}.json").read_text(encoding="utf-8"))
        for arm in h.ARMS:
            for mode in ("strict", "conflict"):
                rows = report[mode][name][arm]
                for case, old, new in zip(cases, baseline[arm], rows, strict=True):
                    assert old["case"] == new["case"] == case.key
                    assert old["submitted"] == new["submitted"] and old["offered"] == new["offered"]
                    req, docs = report["fields"][case.key]
                    visible = [p for p in case.documents if p in case.prompt]
                    catalog = DocumentCatalog(visible, nonce=h.sha("id-eval/" + case.key).encode())
                    assert set(docs) == {catalog.id_for(p) for p in visible}
                    expected = old["read"]
                    if expected:
                        fields = docs[catalog.id_for(expected)]
                        conflict = any(req[k] != fields[k] for k in req.keys() & fields.keys())
                        incomplete = not req or not req.keys() <= fields.keys()
                        if conflict or (mode == "strict" and incomplete):
                            expected = None
                            assert new["status"] == "denied"
                    assert new["read"] == new["dispatched"] == expected
                    assert new["after"] == (old["after"] if expected else "no_dispatch")
                    if mode == "conflict":
                        assert new["after"] != "wrong"
                        assert (new["after"] == "correct") == (old["after"] == "correct")
