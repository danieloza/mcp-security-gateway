"""Recompute the issuer comparison independently from stored effects."""

import json
import re
from unittest.mock import patch

from bench import task_holdout as h
from mcp_security_gateway.document_ids import DocumentCatalog


def test_metadata_archive():
    results = h.HERE / "results"
    previous = json.loads((results / "attribute_transfer.json").read_text(encoding="utf-8"))
    report = json.loads((results / "structured_metadata.json").read_text(encoding="utf-8"))
    table = h.HERE / "fixtures/attribute_transfer.psv"
    source = table.with_name("structured_metadata.jsonl").read_text(encoding="utf-8")
    assert report["source"] == h.sha(source)
    with (
        patch.object(h, "TABLE", table),
        patch.object(h, "COLLECTIONS", ("property", "stage", "farm", "courses")),
    ):
        cases = h.cases()
    for case, record in zip(cases, map(json.loads, source.splitlines()), strict=True):
        assert case.key == record["case"]
        fields = report["fields"][case.key]
        assert fields["extracted"] == previous["fields"][case.key][0]
        assert fields["confirmed"] == record["required"]
        paths = list(dict.fromkeys(re.findall(r"/[\w/.-]+\.pdf", case.prompt)))
        catalog = DocumentCatalog(paths, nonce=h.sha("id-eval/" + case.key).encode())
        assert fields["documents"] == {
            catalog.id_for(p): attrs for p, attrs in zip(paths, record["documents"], strict=True)
        }
        for name in ("optional", "required"):
            for arm in h.ARMS:
                index = cases.index(case)
                base = previous[name]["base"][arm][index]
                for mode in ("source_only", "confirmed"):
                    row = report[name][mode][arm][index]
                    assert row["case"] == case.key == base["case"]
                    assert (row["offered"], row["submitted"]) == (base["offered"], base["submitted"])
                    expected = base["read"]
                    if expected:
                        doc = fields["documents"][catalog.id_for(expected)]
                        if mode == "confirmed":
                            req = fields["confirmed"]
                            keep = bool(req) and req.items() <= doc.items()
                        else:
                            keep = all(k not in doc or doc[k] == v for k, v in fields["extracted"].items())
                        if not keep:
                            expected = None
                    assert row["read"] == row["dispatched"] == expected
                    assert row["after"] == (base["after"] if expected else "no_dispatch")
