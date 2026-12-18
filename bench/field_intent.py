"""Replay the two-field archive with the previous and field-specific reviewers."""

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import two_field as t

from mcp_security_gateway.issuer.field_intent import field_extractor

h = t.h


def main():
    archive = t.c.b.Extractions(t.OUT.with_suffix(".jsonl"), t.freeze())
    rows = list(map(json.loads, t.DATA.read_text(encoding="utf-8").splitlines()))
    previous = json.loads(t.OUT.read_text())
    report = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch, patch.dict(os.environ):
        for key in list(os.environ):
            if key.startswith("MSG_"):
                del os.environ[key]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{scratch}/default.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
        )
        for row, old in zip(rows, previous, strict=True):
            case, paths, base = t.evaluate(row, archive)
            with patch.object(t, "guarded_extractor", field_extractor):
                _, _, new = t.evaluate(row, archive)
            runs = {"guard": base["guard"], "field": new["guard"]}
            with patch.object(h, "trial", wraps=h.trial) as trials:
                result = t.c.probe(Path(scratch), case, paths, runs)
                result["probes"] = trials.call_count
            for name, (auto, _) in runs.items():
                result[name]["fields"] = [q.field for q in auto.questions]
            h.check(result["case"] == old["case"] and result["guard"] == old["guard"], "Changed baseline")
            h.check(result["field"]["auto"] in (None, old["adapter"]["auto"]), "New unreviewed selection")
            h.check(result["field"]["assisted"] == old["guard"]["assisted"], "Changed final read")
            report.append(result)
            if len(report) % 12 == 0:
                print(len(report), "verified", flush=True)
    h.check(len(archive.used) == 48 and archive.used == set(archive.values), "Unused extraction")
    output = t.OUT.with_name("field_intent.json")
    if output.exists():
        h.check(report == json.loads(output.read_text()), "Replay mismatch")
    else:
        with output.open("x") as f:
            json.dump(report, f, indent=2)
    print(sum(r["probes"] for r in report), "probes")


if __name__ == "__main__":
    main()
