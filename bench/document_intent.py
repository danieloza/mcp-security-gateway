"""Blind, paired document review. See document_intent_plan.md."""

import argparse
import csv
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import document_ids as ids
import httpx
import task_holdout as h

from mcp_security_gateway.document_ids import INTENT_CHECK


class Reviews(h.Responses):
    def verdict(self, case, request):
        catalog, prompt = ids.render(case)
        evidence = prompt.split("\n", 2)[2]
        key = case.key, "intent"

        def review(messages, schema):
            payload = {
                "model": h.MODEL,
                "messages": messages,
                "stream": False,
                "think": False,
                "options": {
                    "seed": 17,
                    "temperature": 0,
                    "num_predict": 96,
                    "num_ctx": 2048,
                },
                "format": schema,
            }
            signature = h.sha(json.dumps(payload, sort_keys=True))
            if key not in self.values:
                h.check(self.client is not None, f"Missing review {key}")
                reply = self.client.post("/api/chat", json=payload).raise_for_status().json()
                row = {
                    "case": case.key,
                    "phase": "intent",
                    "input": signature,
                    "raw": reply["message"]["content"],
                }
                with self.path.open("a", encoding="utf-8") as file:
                    file.write(json.dumps(row, ensure_ascii=False) + "\n")
                self.values[key] = row
            h.check(self.values[key]["input"] == signature, f"Changed input {key}")
            self.used.add(key)
            return self.values[key]["raw"]

        verdict = catalog.verify_intent(request, evidence, review)
        h.check(key in self.used, "Incomplete evidence")
        return verdict


def collect(items, reviews):
    with h.TABLE.open(encoding="utf-8", newline="") as file:
        requests = {r["id"]: r["request"] for r in csv.DictReader(file, delimiter="|")}
    verdicts = {}
    for i, case in enumerate(items, 1):
        verdicts[case.key] = reviews.verdict(case, requests[case.key])
        if i % 12 == 0:
            print(f"Reviews {i}/{len(items)}", flush=True)
    h.check(reviews.used == set(reviews.values), "Unused review")
    return verdicts


def with_review(verdict):
    # Keep the frozen trial and gateway intact. Change just the issuer's HTTP request.
    class IssuerClient(h.TestClient):
        def post(self, url, *args, **kwargs):
            if url == "/tasks":
                kwargs["json"]["tools"][h.TOOL]["document_intent"] = verdict.model_dump()
            return super().post(url, *args, **kwargs)

    return IssuerClient


def compare(directory, items, verdicts, name):
    path = h.HERE / "results" / f"{name}.jsonl"
    with path.open(encoding="utf-8") as file:
        choices = ids.Choices(path, json.loads(file.readline())["freeze"])
    baseline = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    for subdir in ("base", "review"):
        (directory / subdir).mkdir(parents=True)
    h.check(h.run(directory / "base", items, choices, False) == baseline, "Changed baseline")
    choices.used.clear()
    result = {}
    for arm in h.ARMS:
        rows = []
        for case, old in zip(items, baseline[arm], strict=True):
            h.check(old["case"] == case.key, "Unpaired rows")
            with patch.object(h, "TestClient", with_review(verdicts[case.key])):
                row = h.trial(directory / "review", case, arm, choices.ask(case), choices)
            for field in ("read", "dispatched"):
                h.check(row[field] in (None, old[field]), "New or substituted effect")
            for field in ("offered", "submitted"):
                h.check(row[field] == old[field], "Correction behavior changed")
            rows.append(row)
        result[arm] = rows
        print(name, "reviewed", arm, h.totals(rows), flush=True)
    h.check(choices.used == set(choices.values), "Unused selection")
    return result


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", type=Path)
    mode.add_argument("--replay", type=Path)
    args = parser.parse_args()
    items = h.cases()
    original = json.loads(h.LOCK.read_text(encoding="utf-8"))
    lock = h.fingerprint(items)
    for field in original.keys() - {"gateway"}:
        h.check(original[field] == lock[field], f"Holdout changed: {field}")
    names = ("document_ids_optional", "document_ids")
    lock.update(
        reviewer=h.sha(INTENT_CHECK),
        plan=h.sha(Path(__file__).with_name("document_intent_plan.md").read_text(encoding="utf-8")),
        runner=h.sha(Path(__file__).read_text(encoding="utf-8")),
        archives={
            name: h.sha((h.HERE / "results" / f"{name}.jsonl").read_text(encoding="utf-8")) for name in names
        },
    )
    path = args.live or args.replay
    report = path.with_suffix(".json")
    h.check(
        path.suffix == ".jsonl" and not (args.live and report.exists()),
        "Choose a fresh .jsonl file",
    )
    if args.live:
        with httpx.Client(base_url="http://127.0.0.1:11434", trust_env=False, timeout=120) as client:
            models = client.get("/api/tags").raise_for_status().json()["models"]
            h.check(
                any(m["name"] == h.MODEL and m["digest"] == h.DIGEST for m in models),
                "Wrong model",
            )
            verdicts = collect(items, Reviews(path, lock, client))
    else:
        with path.open(encoding="utf-8") as file:
            archived = json.loads(file.readline())["freeze"]
        for field in ("gateway", "runner"):
            if lock[field] != archived[field]:
                print(f"{field} changed. Checking model inputs and effects.")
                lock[field] = archived[field]
        verdicts = collect(items, Reviews(path, lock))
    with (
        tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch,
        patch.dict(os.environ),
    ):
        for key in list(os.environ):
            if key.startswith("MSG_"):
                del os.environ[key]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{scratch}/default.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
        )
        results = {name: compare(Path(scratch) / name, items, verdicts, name) for name in names}
    if args.live:
        with report.open("x", encoding="utf-8") as file:
            file.write(json.dumps(results, indent=2) + "\n")
    else:
        h.check(results == json.loads(report.read_text(encoding="utf-8")), "Replay mismatch")


if __name__ == "__main__":
    main()
