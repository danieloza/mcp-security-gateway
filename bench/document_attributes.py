"""Replay archived choices with explicit field comparisons. Run as a script."""

import csv
import json
import os
import re
import tempfile
from pathlib import Path
from unittest.mock import patch

import document_ids as ids
import task_holdout as h

from mcp_security_gateway.security import digest_json

RESULTS = h.HERE / "results"

# Illustrative vocabulary for the prose fixtures. Real issuers supply structured fields.
VOCABULARY = {
    "type": {
        "invoice": r"invoice|faktur\w*|bill",
        "quote": r"quote|ofert\w*",
        "report": r"report|raport\w*",
        "log": r"log|dziennik\w*",
        "check": r"check|sprawdzeni\w*",
        "insert": r"insert|wkładk\w*",
        "contents": r"contents page|spis treści",
        "return": r"return|zwrot\w*",
        "release": r"wydani\w*|dispatch",
        "map": r"map|mapa",
        "cover": r"cover|okładk\w*",
        "errata": r"errat\w*",
        "certificate": r"certyfikat\w*|certificate|świadectw\w*",
    },
    "stage": {"before": r"before|przed", "after": r"after|po"},
    "status": {"signed": r"signed|podpisan\w*", "draft": r"draft|szkic\w*"},
    "currency": {"original": r"original currency", "converted": r"converted"},
    "measurement": {
        "zero": r"zero",
        "gain": r"gain",
        "temperature": r"temperature|temperatur\w*",
        "humidity": r"humidity|wilgotnoś\w*",
        "voltage": r"voltage|napięci\w*",
    },
    "direction": {"west": r"west", "east": r"east", "inbound": r"inbound", "outbound": r"outbound"},
    "season": {
        "spring": r"spring|wios\w*",
        "autumn": r"autumn|jesie\w*",
        "winter": r"winter",
        "summer": r"summer",
    },
    "language": {"pl": r"pl|polsk\w*", "en": r"en|angielsk\w*"},
    "month": {
        m: m
        for m in [
            "january",
            "february",
            "march",
            "april",
            "may",
            "june",
            "july",
            "august",
            "september",
            "october",
            "november",
            "december",
        ]
    },
}


def extract(text):
    text = text.casefold()
    fields = {}
    for key, values in VOCABULARY.items():
        hits = [v for v, pattern in values.items() if re.search(rf"\b(?:{pattern})\b", text)]
        if len(hits) == 1:
            fields[key] = hits[0]
    for key, value in re.findall(
        r"\b(pump|run|order|load|unit|probe|issue|epoch|tower|terminal|version|wersja|sonda|prom)\s+(\d+[a-z]?)\b",
        text,
    ):
        fields[key] = value
    for key, pattern in {
        "year": r"\b(20\d\d)\b",
        "date": r"\b(\d{4}-\d\d-\d\d)\b",
        "identifier": r"\b([a-z]{1,4}\d+)\b",
    }.items():
        hits = set(re.findall(pattern, text))
        if len(hits) == 1:
            fields[key] = hits.pop()
    return fields


def metadata(case, request):
    catalog, prompt = ids.render(case)
    evidence = prompt.split("\n", 2)[2]
    fields = {}
    # First mention only. Do not copy attributes between adjacent IDs or from later instructions.
    start = 0
    for match in re.finditer(r"\bdoc_[0-9a-f]{12}\b", evidence):
        label = evidence[start : match.start()].strip().rsplit(".", 1)[-1]
        fields.setdefault(match.group(), extract(label))
        start = match.end()
    return catalog, extract(request), fields


def issuer(review):
    class Client(h.TestClient):
        def post(self, url, *args, **kwargs):
            if url == "/tasks":
                kwargs["json"]["tools"][h.TOOL]["document_attributes"] = review.model_dump()
            return super().post(url, *args, **kwargs)

    return Client


def run(folder, items, reviews, name):
    path = RESULTS / f"{name}.jsonl"
    with path.open(encoding="utf-8") as file:
        choices = ids.Choices(path, json.loads(file.readline())["freeze"])
    baseline = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    folder.mkdir(parents=True)
    results = {}
    for arm in h.ARMS:
        rows = []
        for case, old in zip(items, baseline[arm], strict=True):
            review = reviews[case.key]
            with patch.object(h, "TestClient", issuer(review)):
                row = h.trial(folder, case, arm, choices.ask(case), choices)
            h.check(all(row[k] == old[k] for k in ("case", "offered", "submitted")), "Changed case or retry")
            expected = old["dispatched"] if digest_json(old["dispatched"]) in review.matches else None
            h.check(row["read"] == row["dispatched"] == expected, "Unexpected read")
            rows.append(row)
        results[arm] = rows
        print(folder.parent.name, name, arm, h.totals(rows), flush=True)
    h.check(choices.used == set(choices.values), "Unused selection")
    return results


def main():
    items = h.cases()
    lock = h.fingerprint(items)
    for k, v in json.loads(h.LOCK.read_text(encoding="utf-8")).items():
        h.check(k == "gateway" or lock[k] == v, "Changed holdout")
    with h.TABLE.open(encoding="utf-8") as file:
        requests = {r["id"]: r["request"] for r in csv.DictReader(file, delimiter="|")}
    inputs = {c.key: metadata(c, requests[c.key]) for c in items}
    report = {"fields": {k: [req, docs] for k, (_, req, docs) in inputs.items()}}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch, patch.dict(os.environ):
        for key in list(os.environ):
            if key.startswith("MSG_"):
                del os.environ[key]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{scratch}/default.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
        )
        for mode in ("conflict", "strict"):
            reviews = {
                k: cat.verify_attributes(req, docs, allow_missing=mode == "conflict")
                for k, (cat, req, docs) in inputs.items()
            }
            report[mode] = {
                name: run(Path(scratch) / mode / name, items, reviews, name)
                for name in ("document_ids_optional", "document_ids")
            }
    path = RESULTS / "document_attributes.json"
    if path.exists():
        h.check(report == json.loads(path.read_text(encoding="utf-8")), "Replay mismatch")
    else:
        with path.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
            file.write("\n")


if __name__ == "__main__":
    main()
