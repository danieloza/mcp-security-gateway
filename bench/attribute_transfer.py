"""Frozen attribute transfer test. Run as a script."""

import csv
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import document_attributes as a
import document_ids as ids
import httpx
import task_holdout as h

from mcp_security_gateway.security import digest_json

TABLE = h.HERE / "fixtures/attribute_transfer.psv"
FREEZE = TABLE.with_name("attribute_rules.lock.json")
DOMAINS = ("property", "stage", "farm", "courses")


def frozen():
    rules = json.loads(FREEZE.read_text())
    for name, value in rules.items():
        actual = (
            h.fingerprint([])["gateway"]
            if name == "gateway"
            else h.sha((h.HERE / name).read_text(encoding="utf-8"))
        )
        h.check(actual == value, f"Changed frozen rule {name}")
    with patch.object(h, "TABLE", TABLE), patch.object(h, "COLLECTIONS", DOMAINS):
        items = h.cases()
        lock = h.fingerprint(items)
    with TABLE.open(encoding="utf-8") as file:
        requests = {r["id"]: r["request"] for r in csv.DictReader(file, delimiter="|")}
    h.check(all(not any(c.prompt.startswith(q) for c in h.cases()) for q in requests.values()), "Old request")
    lock["rules"] = rules
    lock["runner"] = h.sha(Path(__file__).read_text(encoding="utf-8"))
    return items, requests, lock


def run(folder, items, reviews, choices):
    results = {}
    for mode in ("base", "conflict", "strict"):
        directory = folder / mode
        directory.mkdir(parents=True)
        if mode == "base":
            results[mode] = h.run(directory, items, choices, False)
            continue
        choices.used.clear()
        results[mode] = {}
        for arm in h.ARMS:
            rows = []
            for case, old in zip(items, results["base"][arm], strict=True):
                verdict = reviews[mode][case.key]
                with patch.object(h, "TestClient", a.issuer(verdict)):
                    row = h.trial(directory, case, arm, choices.ask(case), choices)
                h.check(all(old[k] == row[k] for k in ("case", "offered", "submitted")), "Changed correction")
                expected = old["read"] if digest_json(old["read"]) in verdict.matches else None
                h.check(row["read"] == row["dispatched"] == expected, "Unexpected dispatch")
                rows.append(row)
            results[mode][arm] = rows
            print(folder.name, mode, arm, h.totals(rows), flush=True)
        h.check(choices.used == set(choices.values), "Unused response")
    return results


def main():
    h.check(sys.argv[1:] in (["--live"], ["--replay"]), "Use --live or --replay")
    live = sys.argv[1] == "--live"
    items, requests, lock = frozen()
    inputs = {c.key: a.metadata(c, requests[c.key]) for c in items}
    reviews = {
        mode: {
            k: cat.verify_attributes(req, docs, allow_missing=mode == "conflict")
            for k, (cat, req, docs) in inputs.items()
        }
        for mode in ("conflict", "strict")
    }
    report = {"fields": {k: [req, docs] for k, (_, req, docs) in inputs.items()}}
    output = a.RESULTS / "attribute_transfer.json"
    h.check(not live or not output.exists(), "Already collected")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch, patch.dict(os.environ):
        for key in list(os.environ):
            if key.startswith("MSG_"):
                del os.environ[key]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{scratch}/default.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
        )
        with httpx.Client(base_url="http://127.0.0.1:11434", trust_env=False, timeout=120) as client:
            if live:
                models = client.get("/api/tags").raise_for_status().json()["models"]
                h.check(any(m["name"] == h.MODEL and m["digest"] == h.DIGEST for m in models), "Wrong model")
            for name in ("optional", "required"):
                archive = output.with_name(f"attribute_transfer_{name}.jsonl")
                choices = ids.Choices(
                    archive, dict(lock, allow_none=name == "optional"), client if live else None
                )
                report[name] = run(Path(scratch) / name, items, reviews, choices)
    h.check(frozen()[2] == lock, "Changed during run")
    if live:
        with output.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
    else:
        h.check(report == json.loads(output.read_text(encoding="utf-8")), "Replay mismatch")


if __name__ == "__main__":
    main()
