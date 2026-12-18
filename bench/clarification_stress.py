"""Frozen PL/EN transfer test. See clarification_stress_plan.md."""

import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx
import requirements as b
import task_holdout as h

from mcp_security_gateway.issuer.evidence import with_literal_evidence
from mcp_security_gateway.security import digest_json

DATA = h.HERE / "fixtures/clarification_stress.jsonl"
OUTPUT = h.HERE / "results/clarification_stress.json"


def freeze():
    rules = json.loads(DATA.with_name("clarification_rules.json").read_text())
    for name, digest in rules.items():
        h.check(h.sha((h.HERE.parent / name).read_text(encoding="utf-8")) == digest, name)
    return {
        "rules": rules,
        "data": h.sha(DATA.read_text(encoding="utf-8")),
        "runner": h.sha(Path(__file__).read_text(encoding="utf-8")),
        "model": h.DIGEST,
    }


def evaluate(row, archive):
    key, field = row["id"], row["field"]
    root = f"/audit/{key}/"
    paths = {v: root + h.sha(key + v)[:10] + ".pdf" for v in row["values"]}
    catalog = b.ids.DocumentCatalog(list(paths.values()), nonce=h.sha(key).encode())
    snapshot = b.metadata.MetadataSnapshot.model_validate(
        {
            "schema_version": "1",
            "documents": [
                {"document_id": catalog.id_for(p), "attributes": {field: v}} for v, p in paths.items()
            ],
        }
    )
    case = h.Case(
        key,
        row["lang"],
        row["group"],
        "audit",
        root,
        paths[row["answer"]],
        frozenset(paths.values()),
        row["request"],
    )

    def extract(messages, schema):
        return archive.extract(case, messages, schema)

    runs = {}
    for name, callback in [("original", extract), ("adapter", with_literal_evidence(extract))]:

        def review(ask=None, callback=callback):
            return b.requirements.review_request(
                catalog, snapshot, row["request"], callback, ask=ask, language=row["lang"]
            )

        auto = review()
        h.check(review(lambda _: None) == auto, "Cancellation changed verdict")
        assisted = review(lambda qs: {q.field: row["answer"] for q in qs})
        h.check(auto.questions == assisted.questions, "Changed questions")
        runs[name] = (auto, assisted)
    return case, paths, runs


def probe(folder, case, paths, runs):
    cache = {}
    result = {}
    for name, (auto, assisted) in runs.items():
        result[name] = {"asked": bool(auto.questions)}
        for mode, decision in [("auto", auto), ("assisted", assisted)]:
            grant = decision.review
            if grant.context_digest not in cache:
                reads = []
                for value, path in paths.items():
                    directory = folder / grant.context_digest / value
                    directory.mkdir(parents=True, exist_ok=True)
                    with patch.object(h, "TestClient", b.s.t.a.issuer(grant)):
                        trial = h.trial(directory, case, "directory", path, None)
                    expected = path if digest_json(path) in grant.matches else None
                    h.check(
                        trial["read"] == trial["dispatched"] == expected and not trial["offered"],
                        "Unexpected effect",
                    )
                    if expected:
                        reads.append(value)
                h.check(len(reads) <= 1, "Multiple matches")
                cache[grant.context_digest] = reads[0] if reads else None
            result[name][mode] = cache[grant.context_digest]
    return dict(case=case.key, probes=2 * len(cache), **result)


def main():
    h.check(sys.argv[1:] in (["--live"], ["--replay"]), "Choose --live or --replay")
    live = sys.argv[1] == "--live"
    h.check(not live or not OUTPUT.exists(), "Already collected")
    lock = freeze()
    rows = list(map(json.loads, DATA.read_text(encoding="utf-8").splitlines()))
    with httpx.Client(base_url="http://127.0.0.1:11434", trust_env=False, timeout=180) as client:
        if live:
            models = client.get("/api/tags").raise_for_status().json()["models"]
            h.check(any(m["name"] == h.MODEL and m["digest"] == h.DIGEST for m in models), "Wrong model")
        archive = b.Extractions(OUTPUT.with_suffix(".jsonl"), lock, client if live else None)
        tasks = [evaluate(row, archive) for row in rows]
        h.check(len(archive.used) == 48 and archive.used == set(archive.values), "Bad responses")
        print("48 extracted", flush=True)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch, patch.dict(os.environ):
        for k in list(os.environ):
            if k.startswith("MSG_"):
                del os.environ[k]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{scratch}/default.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
        )
        report = [probe(Path(scratch), *task) for task in tasks]
    h.check(freeze() == lock, "Freeze changed")
    if live:
        with OUTPUT.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
    else:
        h.check(report == json.loads(OUTPUT.read_text()), "Replay mismatch")
    print(sum(r["probes"] for r in report), "probes")


if __name__ == "__main__":
    main()
