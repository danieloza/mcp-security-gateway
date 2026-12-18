"""Replay the transfer set with simulated source metadata and optional structured requests."""

import json
import os
import re
import tempfile
from pathlib import Path
from unittest.mock import patch

import attribute_transfer as t
import document_ids as ids
import task_holdout as h

from mcp_security_gateway.issuer.metadata import MetadataSnapshot

SOURCE = t.TABLE.with_name("structured_metadata.jsonl")
RESULTS = h.HERE / "results"


def build(items, requests):
    rows = [json.loads(line) for line in SOURCE.read_text(encoding="utf-8").splitlines()]
    reviews = {"conflict": {}, "strict": {}}
    fields = {}
    for case, row in zip(items, rows, strict=True):
        h.check(row["case"] == case.key, "Unpaired metadata")
        catalog, prompt = ids.render(case)
        refs = dict.fromkeys(re.findall(r"\bdoc_[0-9a-f]{12}\b", prompt.split("\n", 2)[2]))
        docs = dict(zip(refs, row["documents"], strict=True))
        snapshot = MetadataSnapshot.model_validate(
            {
                "schema_version": "1",
                "documents": [{"document_id": ref, "attributes": attrs} for ref, attrs in docs.items()],
            }
        )
        extracted = t.a.extract(requests[case.key])
        reviews["conflict"][case.key] = snapshot.review(catalog, extracted, allow_missing=True)
        reviews["strict"][case.key] = snapshot.review(catalog, row["required"])
        fields[case.key] = {"extracted": extracted, "confirmed": row["required"], "documents": docs}
    return reviews, fields


def main():
    items, requests, lock = t.frozen()
    reviews, fields = build(items, requests)
    original = json.loads((RESULTS / "attribute_transfer.json").read_text(encoding="utf-8"))
    report = {"fields": fields, "source": h.sha(SOURCE.read_text(encoding="utf-8"))}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch, patch.dict(os.environ):
        for key in list(os.environ):
            if key.startswith("MSG_"):
                del os.environ[key]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{scratch}/default.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
        )
        for name in ("optional", "required"):
            archive = RESULTS / f"attribute_transfer_{name}.jsonl"
            choices = ids.Choices(archive, dict(lock, allow_none=name == "optional"))
            runs = t.run(Path(scratch) / name, items, reviews, choices)
            h.check(runs["base"] == original[name]["base"], "Changed original choices or effects")
            report[name] = {"source_only": runs["conflict"], "confirmed": runs["strict"]}
    output = RESULTS / "structured_metadata.json"
    if output.exists():
        h.check(report == json.loads(output.read_text(encoding="utf-8")), "Replay mismatch")
    else:
        with output.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
            file.write("\n")


if __name__ == "__main__":
    main()
