"""Pair corrected evidence with the original 48 archived extraction responses."""

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import requirements as b
import task_holdout as h

from mcp_security_gateway.issuer.evidence import with_literal_evidence


def collect():
    items, requests, lock = b.s.t.frozen()
    path = b.s.RESULTS / "requirements.jsonl"
    with path.open(encoding="utf-8") as file:
        freeze = json.loads(file.readline())["freeze"]
    for name, digest in freeze["inputs"].items():
        h.check(h.sha((h.HERE.parent / name).read_text(encoding="utf-8")) == digest, "Changed input")
    archive = b.Extractions(path, freeze)
    original = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    old, details = b.collect(items, requests, archive)
    h.check(details == original["details"], "Original questions changed")
    review = b.requirements.review_request

    def adapted(catalog, snapshot, request, extract, **kwargs):
        return review(catalog, snapshot, request, with_literal_evidence(extract), **kwargs)

    with patch.object(b.requirements, "review_request", adapted):
        new, updated = b.collect(items, requests, archive)
    for key, row in updated.items():
        h.check(set(row["asked"]) <= set(details[key]["asked"]), "Extra question")
        h.check(old["strict"][key] == new["strict"][key], "Changed assisted grant")
    return items, lock, new, updated, original


def main():
    items, lock, reviews, details, original = collect()
    report = {"details": details}
    print(
        "Rounds",
        sum(bool(v["asked"]) for v in details.values()),
        "Fields",
        sum(len(v["asked"]) for v in details.values()),
        flush=True,
    )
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
            choices = b.ids.Choices(
                b.s.RESULTS / f"attribute_transfer_{name}.jsonl", dict(lock, allow_none=name == "optional")
            )
            runs = b.s.t.run(Path(scratch) / name, items, reviews, choices)
            h.check(runs["strict"] == original[name]["assisted"], "Changed assisted effects")
            report[name] = {"automatic": runs["conflict"], "assisted": runs["strict"]}
    output = b.s.RESULTS / "literal_evidence.json"
    if output.exists():
        h.check(json.loads(output.read_text(encoding="utf-8")) == report, "Replay mismatch")
    else:
        with output.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)


if __name__ == "__main__":
    main()
