"""Replay the frozen clarification archive with a veto before acceptance."""

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import clarification_stress as stress
import task_holdout as h
from score_clarification import score

from mcp_security_gateway.issuer.intent import guarded_extractor


def main():
    archive = stress.b.Extractions(stress.OUTPUT.with_suffix(".jsonl"), stress.freeze())
    rows = list(map(json.loads, stress.DATA.read_text(encoding="utf-8").splitlines()))
    previous = json.loads(stress.OUTPUT.read_text())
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
            case, paths, base = stress.evaluate(row, archive)
            with patch.object(stress, "with_literal_evidence", guarded_extractor):
                _, _, new = stress.evaluate(row, archive)
            runs = {"adapter": base["adapter"], "guard": new["adapter"]}
            result = stress.probe(Path(scratch), case, paths, runs)
            h.check(result["case"] == old["case"] and result["adapter"] == old["adapter"], "Baseline changed")
            before, after = result["adapter"], result["guard"]
            h.check(after["auto"] in (None, before["auto"]), "New unattended effect")
            if score(row, before) == "correct":
                h.check(after["auto"] == before["auto"], "Lost correct read")
            if before != after:
                print(case.key, before, after, flush=True)
            report.append(result)
    h.check(len(archive.used) == 48 and archive.used == set(archive.values), "Unused response")
    output = stress.OUTPUT.with_name("intent_guard.json")
    if output.exists():
        h.check(report == json.loads(output.read_text()), "Replay mismatch")
    else:
        with output.open("x") as file:
            json.dump(report, file, indent=2)
    print(sum(r["probes"] for r in report), "probes")


if __name__ == "__main__":
    main()
