"""Verify the frozen extractions and both downstream conditions without inference."""

import csv
import json

from bench import task_holdout as h
from mcp_security_gateway.document_ids import DocumentCatalog


def test_extraction_evidence():
    results = h.HERE / "results"
    records = (results / "requirements.jsonl").read_text(encoding="utf-8").splitlines()
    header, *responses = map(json.loads, records)
    with (h.HERE / "fixtures/attribute_transfer.psv").open(encoding="utf-8") as file:
        rows = list(csv.DictReader(file, delimiter="|"))
    assert len(rows) == len(responses) == 48
    fields = json.loads((results / "structured_metadata.json").read_text(encoding="utf-8"))["fields"]
    original = json.loads((results / "attribute_transfer.json").read_text(encoding="utf-8"))
    report = json.loads((results / "requirements.json").read_text(encoding="utf-8"))
    assert header["freeze"]["ollama_digest"] == h.DIGEST
    for i, (row, response) in enumerate(zip(rows, responses, strict=True)):
        key = row["id"]
        assert response["case"] == key
        data = json.loads(response["raw"])
        docs = fields[key]["documents"]
        assert set(data) == {k for doc in docs.values() for k in doc}
        known = {
            k: v["value"]
            for k, v in data.items()
            if v["value"] is not None and v["quote"].strip() and v["quote"] in row["request"]
        }
        missing = sorted(data.keys() - known.keys())
        answers = {k: fields[key]["confirmed"][k] for k in missing if k in fields[key]["confirmed"]}
        assert report["details"][key] == {"extracted": known, "asked": missing, "answers": answers}
        for name in ("optional", "required"):
            for arm in h.ARMS:
                base = original[name]["base"][arm][i]
                for mode in ("automatic", "assisted"):
                    result = report[name][mode][arm][i]
                    assert result["case"] == base["case"] == key
                    assert result["submitted"] == base["submitted"] and result["offered"] == base["offered"]
                    req = known if mode == "automatic" else known | answers
                    matches = [ref for ref, attrs in docs.items() if req.items() <= attrs.items()]
                    expected = None
                    if base["read"] and req.keys() == data.keys() and len(matches) == 1:
                        catalog = DocumentCatalog([base["read"]], nonce=h.sha("id-eval/" + key).encode())
                        if catalog.id_for(base["read"]) in matches:
                            expected = base["read"]
                    assert result["read"] == result["dispatched"] == expected
                    assert result["after"] == (base["after"] if expected else "no_dispatch")
