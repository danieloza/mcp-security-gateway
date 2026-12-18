"""Run from the checkout with the agent extra. See docs/AGENT_LAB.md."""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from statistics import median
from threading import Lock
from time import perf_counter
from typing import TypedDict

import httpx
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from langgraph.graph import END, START, StateGraph
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
import document_ids as ids
import task_holdout as h

from mcp_security_gateway.retry import read_with_correction

SCENARIOS = ("I07", "I01", "C11")
ORG = "org_danex"
ORIGIN = "http://127.0.0.1:8765"


class State(TypedDict, total=False):
    first: str | None
    status: str
    verified: bool


def clock():
    return perf_counter() * 1000


class Lab:
    def __init__(self, directory, key):
        from mcp_security_gateway.main import create_app
        from mcp_security_gateway.repository import SQLiteRepository
        from mcp_security_gateway.services import GatewayService

        h.check(key in SCENARIOS, "Unknown scenario")
        self.case = next(c for c in h.cases() if c.key == key)
        self.directory = directory
        self.effects = []
        registry, self.upstream = h.registry_for(self.case, self.effects)
        self.repo = SQLiteRepository(f"sqlite:///{directory / 'lab.db'}")
        rates = h.InMemoryRateLimitStore()
        self.gateway = GatewayService(self.repo, rates, upstreams=registry)
        self.client = TestClient(create_app(self.repo, rates, upstreams=registry))
        self.client.post("/upstreams/up_lab/sync", headers=h.ADMIN).raise_for_status()
        self.events = []
        self.exporter = InMemorySpanExporter()
        self.provider = TracerProvider()
        self.provider.add_span_processor(SimpleSpanProcessor(self.exporter))
        self.tracer = self.provider.get_tracer("gateway.agent_lab")

    def step(self, title, detail, action):
        start = clock()
        with self.tracer.start_as_current_span(
            title, record_exception=False, set_status_on_exception=False
        ) as span:
            value = action()
            span.set_attribute("lab.step", title)
        self.events.append({"title": title, "detail": detail, "ms": round(clock() - start, 2)})
        return value

    def issue(self, limit=1):
        self.grant = (
            self.client.post(
                "/tasks",
                headers=h.ADMIN,
                json={
                    "workload_id": "usr_ops",
                    "max_calls": limit,
                    "expires_in_seconds": 300,
                    "allow_external_transfer": True,
                    "tools": {h.TOOL: {"equals": {"path": self.case.target}}},
                },
            )
            .raise_for_status()
            .json()
        )
        self.headers = {
            "Authorization": "Bearer msg-ops-demo",
            "X-Gateway-Task": self.grant.pop("task_token"),
        }

    def call(self, path, meta):
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": h.TOOL, "arguments": {"path": path}, "_meta": meta},
        }
        return (
            self.client.post("/mcp", headers=self.headers, json=payload)
            .raise_for_status()
            .json()["result"]["structuredContent"]
        )

    def invoke(self, tool, args, meta):
        h.check(tool == h.TOOL and set(args) == {"path"}, "Unexpected tool")
        path = args["path"]
        result = self.step("Gateway decision", path, lambda: self.call(path, meta))
        record = self.repo.get_request(ORG, result["requestId"])
        h.check(
            record.task_digest == self.grant["task_digest"]
            and record.retry_of == meta.get("gateway/retryOf"),
            "Binding mismatch",
        )
        self.events[-1].update(
            status=result["status"],
            reason=record.risk_reason,
            policy=record.policy_id,
            request=record.id,
            parent=record.retry_of,
        )
        return result

    def run(self, choices):
        case = self.case
        catalog, prompt = ids.render(case)

        def issue(state):
            self.step("Task issued", case.target, self.issue)
            return {"status": "ready"}

        def propose(previous=None):
            path = self.step(
                "Correct selection" if previous else "Select document",
                h.MODEL,
                lambda: choices.ask(case, previous),
            )
            self.events[-1]["detail"] = catalog.id_for(path) if path else "No valid selection"
            return path

        def govern(state):
            first = state["first"]
            if first is None:
                return {"status": "abstained"}
            result = read_with_correction(self.invoke, h.TOOL, first, lambda _: propose(first))
            return {"status": result["status"]}

        def verify(state):
            def check():
                task = self.repo.get_task(ORG, self.grant["id"])
                count = len(self.effects)
                h.check(
                    count == len(self.upstream.calls) == task.calls_used and count <= 1, "Budget mismatch"
                )
                h.check(
                    self.effects == ([case.target] if state["status"] == "executed" else []), "Wrong effect"
                )
                h.check(self.gateway.verify_audit_chain(ORG), "Audit mismatch")
                return True

            return {
                "verified": self.step("Audit verified", "Task budget, upstream effects and HMAC chain", check)
            }

        graph = StateGraph(State)
        graph.add_node("issue", issue)
        graph.add_node("choose", lambda state: {"first": propose()})
        graph.add_node("govern", govern)
        graph.add_node("verify", verify)
        for start, end in [
            (START, "issue"),
            ("issue", "choose"),
            ("choose", "govern"),
            ("govern", "verify"),
            ("verify", END),
        ]:
            graph.add_edge(start, end)
        app = graph.compile()
        start = clock()
        with self.tracer.start_as_current_span(
            "agent.run", record_exception=False, set_status_on_exception=False
        ) as span:
            final = app.invoke({"status": "start"})
            span.set_attribute("agent.outcome", final["status"])
            span.set_attribute("agent.dispatches", len(self.effects))
            trace = f"{span.get_span_context().trace_id:032x}"
        return {
            "case": case.key,
            "question": case.prompt.split(". ", 1)[0] + ".",
            "evidence": prompt.split("\n", 2)[2],
            "status": final["status"],
            "verified": final["verified"],
            "dispatches": len(self.effects),
            "events": self.events,
            "total": round(clock() - start, 2),
            "trace": trace,
            "task": self.grant["task_digest"],
        }

    def close(self):
        self.client.close()
        self.provider.shutdown()


def execute(key, live=True):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
        lab = Lab(Path(scratch), key)
        try:
            if live:
                with httpx.Client(base_url="http://127.0.0.1:11434", trust_env=False, timeout=120) as client:
                    models = client.get("/api/tags").raise_for_status().json()["models"]
                    h.check(
                        any(m["name"] == h.MODEL and m["digest"] == h.DIGEST for m in models),
                        "Wrong local model",
                    )
                    result = lab.run(
                        ids.Choices(Path(scratch) / "choices.jsonl", {"allow_none": True}, client)
                    )
            else:
                path = h.HERE / "results/document_ids_optional.jsonl"
                with path.open(encoding="utf-8") as file:
                    result = lab.run(ids.Choices(path, json.loads(file.readline())["freeze"]))
            result["live"] = live
            result["spans"] = [
                {
                    "name": s.name,
                    "ms": round((s.end_time - s.start_time) / 1e6, 2),
                    "attributes": dict(s.attributes),
                }
                for s in lab.exporter.get_finished_spans()
            ]
            return result
        finally:
            lab.close()


def benchmark(n):
    h.check(10 <= n <= 400, "Choose 10 to 400 samples")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
        lab = Lab(Path(scratch), "I07")
        try:
            lab.issue(n + 3)
            args = {"path": lab.case.target}
            denied = next(p for p in lab.case.documents if p != lab.case.target)

            def through(path, expected):
                h.check(lab.call(path, {})["status"] == expected, "Unexpected decision")

            def measure(fn):
                for _ in range(3):
                    fn()
                times = []
                start = clock()
                for _ in range(n):
                    t = clock()
                    fn()
                    times.append(clock() - t)
                return {
                    "p50_ms": round(median(times), 5),
                    "p95_ms": round(sorted(times)[(95 * n - 1) // 100], 5),
                    "calls_per_second": round(1000 * n / (clock() - start), 2),
                }

            direct = measure(lambda: lab.upstream.call_tool("read", args))
            lab.effects.clear()
            lab.upstream.calls.clear()
            allow = measure(lambda: through(lab.case.target, "executed"))
            block = measure(lambda: through(denied, "denied"))
            h.check(
                len(lab.effects) == n + 3 and lab.gateway.verify_audit_chain(ORG), "Benchmark audit mismatch"
            )
            return {
                "n": n,
                "direct": direct,
                "allow": allow,
                "deny": block,
                "median_delta_ms": round(allow["p50_ms"] - direct["p50_ms"], 5),
            }
        finally:
            lab.close()


def serve():
    import uvicorn

    from mcp_security_gateway.main import app

    gate = Lock()

    @app.post("/agent-lab/{key}", include_in_schema=False)
    def run(key: str, request: Request):
        if (
            request.headers.get("origin") != ORIGIN
            or request.headers.get("x-agent-lab") != "1"
            or key not in SCENARIOS
        ):
            raise HTTPException(403, "Local scenarios only")
        if not gate.acquire(blocking=False):
            raise HTTPException(429, "Lab busy")
        try:
            return execute(key)
        except Exception as exc:
            raise HTTPException(503, "Check the local model and gateway. No fallback run.") from exc
        finally:
            gate.release()

    uvicorn.run(app, host="127.0.0.1", port=8765)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["serve", "live", "replay", "benchmark"])
    parser.add_argument("--samples", type=int, default=50)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        for name in list(os.environ):
            if name.startswith(("MSG_", "LANGCHAIN_", "LANGSMITH_")):
                del os.environ[name]
        os.environ.update(
            MSG_DATABASE_URL=f"sqlite:///{work}/demo.db",
            MSG_TASK_REQUIRED_USERS="usr_ops",
            MSG_RETRY_READ_TOOLS=h.TOOL,
            MSG_RATE_LIMIT_PER_MINUTE="1000",
        )
        if args.mode == "serve":
            serve()
        else:
            report = (
                benchmark(args.samples)
                if args.mode == "benchmark"
                else [execute(k, args.mode == "live") for k in SCENARIOS]
            )
            print(json.dumps(report, indent=2))
