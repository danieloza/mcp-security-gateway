"""Verify ID membership and reconstruct the host's read from each recorded choice."""

import json

import pytest

from bench import task_holdout as h
from mcp_security_gateway.document_ids import ID_HINT, DocumentCatalog


@pytest.mark.parametrize("name", ["document_ids", "document_ids_optional"])
def test_document_id_evidence(name):
    results = h.HERE / "results"
    records = (results / (name + ".jsonl")).read_text(encoding="utf-8").splitlines()
    rows = json.loads((results / (name + ".json")).read_text(encoding="utf-8"))
    answers = {(r["case"], r["phase"]): r["raw"] for r in map(json.loads, records[1:])}
    assert len(answers) == len(records) - 1
    used = set()
    for arm in h.ARMS:
        for case, row in zip(h.cases(), rows[arm], strict=True):
            assert row["case"] == case.key
            visible = [path for path in case.documents if path in case.prompt]
            catalog = DocumentCatalog(visible, nonce=h.sha("id-eval/" + case.key).encode())
            assert (case.target in visible) == (case.group != "missing")
            check_selection(case, catalog, answers, used, arm, row, name.endswith("optional"))
    assert used == answers.keys()


def check_selection(case, catalog, answers, used, arm, row, optional):
    dispatched = []
    decisions = []
    parent = "req_" + "a" * 24

    def selection(phase):
        used.add((case.key, phase))
        raw = answers[case.key, phase]
        assert catalog.resolve(raw) is not None or (optional and json.loads(raw) == {"document_id": "NONE"})
        return raw

    def invoke(tool, args, meta):
        assert tool == "lab.read" and set(args) == {"path"}
        assert meta == ({"gateway/retryOf": parent} if decisions else {})
        decisions.append(args["path"])
        if h.permitted(case, arm, args["path"]):
            dispatched.append(args["path"])
            return {"status": "executed"}
        return {"status": "denied", "retryCode": "correct_path", "requestId": parent}

    def revise(hint):
        assert hint == ID_HINT and row["offered"]
        return selection("correction")

    catalog.read(invoke, "lab.read", selection("first"), revise)
    assert len(decisions) <= 2 and row["submitted"] == (len(decisions) == 2)
    assert dispatched == ([row["read"]] if row["read"] else [])
    assert row["dispatched"] == row["read"]
    assert row["after"] == h.outcome(case, dispatched, dispatched)
