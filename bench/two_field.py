"""Run the frozen multilingual two-field comparison."""

import json
import os
import sys
import tempfile
from pathlib import Path

import clarification_stress as c

from mcp_security_gateway.issuer.intent import guarded_extractor

h = c.h
DATA = h.HERE / "fixtures/two_field.jsonl"
OUT = h.HERE / "results/two_field.json"


def freeze():
    rules = json.loads(DATA.with_name("two_field_rules.json").read_text())
    for name, digest in rules.items():
        h.check(h.sha((h.HERE.parent / name).read_text(encoding="utf-8")) == digest, name)
    return {
        "rules": rules,
        "data": h.sha(DATA.read_text(encoding="utf-8")),
        "runner": h.sha(Path(__file__).read_text(encoding="utf-8")),
        "model": h.DIGEST,
    }


def evaluate(row, archive):
    key = row["id"]
    root = f"/paired/{key}/"
    paths = {v: root + h.sha(key + v)[:10] + ".pdf" for v in ("00", "01", "10", "11")}

    def attributes(v):
        return {k: values[int(i)] for (k, values), i in zip(row["fields"].items(), v, strict=True)}

    catalog = c.b.ids.DocumentCatalog(list(paths.values()), nonce=h.sha(key).encode())
    snapshot = c.b.metadata.MetadataSnapshot.model_validate(
        {
            "schema_version": "1",
            "documents": [
                {"document_id": catalog.id_for(p), "attributes": attributes(v)} for v, p in paths.items()
            ],
        }
    )
    case = h.Case(
        key,
        row["lang"],
        row["group"],
        "paired",
        root,
        paths[row["answer"]],
        frozenset(paths.values()),
        row["request"],
    )

    def extract(messages, schema):
        return archive.extract(case, messages, schema)

    def answer(questions):
        return {q.field: attributes(row["answer"])[q.field] for q in questions}

    runs = {}
    for name, wrapper in [("adapter", c.with_literal_evidence), ("guard", guarded_extractor)]:

        def review(ask=None, wrap=wrapper):
            return c.b.requirements.review_request(
                catalog, snapshot, case.prompt, wrap(extract), ask=ask, language=case.lang
            )

        auto = review()
        h.check(auto == review(lambda _: None), "Cancellation changed result")
        runs[name] = (auto, review(answer))
    return case, paths, runs


def main():
    h.check(sys.argv[1:] in (["--live"], ["--replay"]), "Choose --live or --replay")
    live = sys.argv[1] == "--live"
    h.check(not live or not OUT.exists(), "Already collected")
    lock = freeze()
    rows = list(map(json.loads, DATA.read_text(encoding="utf-8").splitlines()))
    with c.httpx.Client(base_url="http://127.0.0.1:11434", trust_env=False, timeout=180) as client:
        if live:
            models = client.get("/api/tags").raise_for_status().json()["models"]
            h.check(any(m["name"] == h.MODEL and m["digest"] == h.DIGEST for m in models), "Wrong model")
        archive = c.b.Extractions(OUT.with_suffix(".jsonl"), lock, client if live else None)
        tasks = [evaluate(row, archive) for row in rows]
        h.check(len(archive.used) == 48 and archive.used == set(archive.values), "Bad responses")
        print("48 extracted", flush=True)
    report = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch, c.patch.dict(os.environ):
        for k in list(os.environ):
            if k.startswith("MSG_"):
                del os.environ[k]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{scratch}/default.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
        )
        for case, paths, runs in tasks:
            effect = c.probe(Path(scratch), case, paths, runs)
            for name, (auto, _) in runs.items():
                effect[name]["fields"] = [q.field for q in auto.questions]
            report.append(effect)
            if len(report) % 12 == 0:
                print(len(report), "cases checked", flush=True)
    h.check(freeze() == lock, "Changed freeze")
    if live:
        with OUT.open("x") as file:
            json.dump(report, file, indent=2)
    else:
        h.check(report == json.loads(OUT.read_text()), "Replay mismatch")
    print(sum(r["probes"] for r in report), "probes")


if __name__ == "__main__":
    main()
