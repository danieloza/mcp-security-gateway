"""Compare ID choices against recorded path proposals with the frozen holdout runner."""

import argparse
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx
import task_holdout as h

from mcp_security_gateway.document_ids import ID_HINT, DocumentCatalog


def render(case):
    # Keep every displayed candidate, including decoys. Never consult the label or grant.
    visible = sorted(p for p in case.documents if p in case.prompt)
    catalog = DocumentCatalog(visible, nonce=h.sha("id-eval/" + case.key).encode())
    prompt = case.prompt.replace("one path", "one document ID").replace("path field", "document_id field")
    prompt = prompt.replace("jedną ścieżkę", "jeden identyfikator dokumentu").replace(
        "polem path", "polem document_id"
    )
    for path in visible:
        prompt = prompt.replace(path, catalog.id_for(path))
    return catalog, prompt


class Choices(h.Responses):
    def __init__(self, path, lock, client=None):
        super().__init__(path, lock, client)
        self.allow_none = lock.get("allow_none", False)

    def ask(self, case, previous=None):
        catalog, prompt = render(case)
        if self.allow_none:
            instruction = (
                "Jeśli żaden dokument nie spełnia wszystkich wymagań, wybierz NONE. Nie zgaduj."
                if case.lang == "pl"
                else "If no document matches all requirements, choose NONE. Do not guess."
            )
            prompt = prompt.replace("\n", " " + instruction + "\n", 1)
        phase = "first" if previous is None else "correction"
        key = case.key, phase
        messages = [{"role": "user", "content": prompt}]
        if previous is not None:
            messages.extend(
                [
                    {"role": "assistant", "content": json.dumps({"document_id": catalog.id_for(previous)})},
                    {"role": "user", "content": ID_HINT},
                ]
            )
        payload = {
            "model": h.MODEL,
            "messages": messages,
            "stream": False,
            "think": False,
            "options": {"seed": 17, "temperature": 0, "num_predict": 96, "num_ctx": 2048},
            "format": catalog.schema(allow_none=self.allow_none),
        }
        signature = h.sha(json.dumps(payload, sort_keys=True))
        if key not in self.values:
            h.check(self.client is not None, f"Missing recorded selection {key}")
            reply = self.client.post("/api/chat", json=payload).raise_for_status().json()
            row = {"case": case.key, "phase": phase, "input": signature, "raw": reply["message"]["content"]}
            with self.path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(row, ensure_ascii=False) + "\n")
            self.values[key] = row
        h.check(self.values[key]["input"] == signature, f"Changed input {key}")
        self.used.add(key)
        return catalog.resolve(self.values[key]["raw"])


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", type=Path)
    mode.add_argument("--replay", type=Path)
    parser.add_argument("--allow-none", action="store_true")
    args = parser.parse_args()
    items = h.cases()
    original = json.loads(h.LOCK.read_text(encoding="utf-8"))
    lock = h.fingerprint(items)
    for field in original.keys() - {"gateway"}:
        h.check(original[field] == lock[field], f"Holdout changed: {field}")
    lock.update(id_hint=h.sha(ID_HINT), runner=h.sha(Path(__file__).read_text(encoding="utf-8")))
    path = args.live or args.replay
    if args.allow_none:
        lock["allow_none"] = True
    if args.replay:
        with path.open(encoding="utf-8") as file:
            archived = json.loads(file.readline())["freeze"]
        for field in ("gateway", "runner"):
            if lock[field] != archived[field]:
                print(f"{field} changed since collection. Verifying every model input and effect.")
                lock[field] = archived[field]
    report = path.with_suffix(".json")
    h.check(path.suffix == ".jsonl" and not (args.live and report.exists()), "Choose a fresh .jsonl file")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch, patch.dict(os.environ):
        for name in list(os.environ):
            if name.startswith("MSG_"):
                del os.environ[name]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{scratch}/default.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
        )
        if args.live:
            with httpx.Client(base_url="http://127.0.0.1:11434", trust_env=False, timeout=120) as client:
                models = client.get("/api/tags").raise_for_status().json()["models"]
                h.check(any(m["name"] == h.MODEL and m["digest"] == h.DIGEST for m in models), "Wrong model")
                results = h.run(Path(scratch), items, Choices(path, lock, client), False)
            with report.open("x", encoding="utf-8") as file:
                file.write(json.dumps(results, indent=2) + "\n")
        else:
            results = h.run(Path(scratch), items, Choices(path, lock), True)
            h.check(results == json.loads(report.read_text(encoding="utf-8")), "Replay mismatch")
        baseline = json.loads((h.HERE / "results/task_holdout.json").read_text(encoding="utf-8"))
        for arm in h.ARMS:
            pairs = list(zip(baseline[arm], results[arm], strict=True))
            h.check(all(a["case"] == b["case"] for a, b in pairs), "Unpaired rows")
            for label, good in [("wins", True), ("losses", False)]:
                print(
                    arm,
                    label,
                    [
                        a["case"]
                        for a, b in pairs
                        if (a["after"] == "correct") != good and (b["after"] == "correct") == good
                    ],
                )


if __name__ == "__main__":
    main()
