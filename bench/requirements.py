"""Replay frozen ID choices with automatic and assisted request extraction."""

import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import document_ids as ids
import httpx
import structured_metadata as s
import task_holdout as h

from mcp_security_gateway.issuer import metadata, requirements


class Extractions(h.Responses):
    def extract(self, case, messages, schema):
        key = case.key, "extract"
        payload = dict(
            model=h.MODEL,
            messages=messages,
            format=schema,
            stream=False,
            think=False,
            options=dict(seed=17, temperature=0, num_predict=256, num_ctx=4096),
        )
        signature = h.sha(json.dumps(payload, sort_keys=True))
        if key not in self.values:
            h.check(self.client is not None, "Missing response")
            reply = self.client.post("/api/chat", json=payload).raise_for_status().json()
            row = {
                "case": case.key,
                "phase": "extract",
                "input": signature,
                "raw": reply["message"]["content"],
            }
            with self.path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(row, ensure_ascii=False) + "\n")
            self.values[key] = row
        h.check(self.values[key]["input"] == signature, "Changed extraction input")
        self.used.add(key)
        return self.values[key]["raw"]


def collect(items, requests, archive):
    source = json.loads((s.RESULTS / "structured_metadata.json").read_text(encoding="utf-8"))["fields"]
    reviews = {"conflict": {}, "strict": {}}
    details = {}
    for i, case in enumerate(items, 1):
        key = case.key
        catalog, _ = ids.render(case)
        fields = source[key]
        snapshot = metadata.MetadataSnapshot.model_validate(
            {
                "schema_version": "1",
                "documents": [
                    {"document_id": ref, "attributes": attrs} for ref, attrs in fields["documents"].items()
                ],
            }
        )

        def extract(messages, schema, current=case):
            return archive.extract(current, messages, schema)

        def simulate(questions, confirmed=fields["confirmed"]):
            return {q.field: confirmed[q.field] for q in questions if q.field in confirmed}

        for mode, ask in (("conflict", None), ("strict", simulate)):
            result = requirements.review_request(
                catalog, snapshot, requests[key], extract, ask=ask, language=case.lang
            )
            reviews[mode][key] = result.review
        details[key] = {
            "extracted": result.extracted,
            "asked": [q.field for q in result.questions],
            "answers": simulate(result.questions),
        }
        if i % 12 == 0:
            print("Extracted", i, flush=True)
    h.check(len(archive.used) == 48 and archive.used == set(archive.values), "Missing or unused responses")
    return reviews, details


def main():
    h.check(sys.argv[1:] in (["--live"], ["--replay"]), "Use --live or --replay")
    live = sys.argv[1] == "--live"
    items, requests, lock = s.t.frozen()
    files = [
        Path(__file__),
        Path(requirements.__file__),
        Path(metadata.__file__),
        h.HERE / "requirements_plan.md",
        s.RESULTS / "structured_metadata.json",
    ]
    freeze = {
        **lock,
        "inputs": {
            p.resolve().relative_to(h.HERE.parent).as_posix(): h.sha(p.read_text(encoding="utf-8"))
            for p in files
        },
    }
    output = s.RESULTS / "requirements.json"
    h.check(not live or not output.exists(), "Already collected")
    with httpx.Client(base_url="http://127.0.0.1:11434", trust_env=False, timeout=180) as client:
        if live:
            models = client.get("/api/tags").raise_for_status().json()["models"]
            h.check(any(m["name"] == h.MODEL and m["digest"] == h.DIGEST for m in models), "Wrong model")
        archive = Extractions(output.with_suffix(".jsonl"), freeze, client if live else None)
        reviews, details = collect(items, requests, archive)
    report = {"details": details}
    original = json.loads((s.RESULTS / "attribute_transfer.json").read_text(encoding="utf-8"))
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
            choices = ids.Choices(
                s.RESULTS / f"attribute_transfer_{name}.jsonl", dict(lock, allow_none=name == "optional")
            )
            runs = s.t.run(Path(scratch) / name, items, reviews, choices)
            h.check(runs["base"] == original[name]["base"], "Original effects changed")
            report[name] = {"automatic": runs["conflict"], "assisted": runs["strict"]}
    if live:
        with output.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
    else:
        h.check(report == json.loads(output.read_text(encoding="utf-8")), "Replay mismatch")


if __name__ == "__main__":
    main()
