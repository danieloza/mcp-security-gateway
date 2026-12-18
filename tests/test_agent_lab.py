import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mcp_security_gateway.observability import GatewayTelemetry

ROOT = Path(__file__).resolve().parents[1]


def test_dashboard_recordings():
    source = (ROOT / "src/mcp_security_gateway/dashboard.js").read_text(encoding="utf-8")
    runs, _ = json.JSONDecoder().raw_decode(source.split("const agentRuns = ", 1)[1])
    assert [r["case"] for r in runs] == ["I07", "I01", "C11"]
    check_effects(runs)


def check_effects(runs):
    for run, expected in zip(runs, [["denied", "executed"], ["executed"], ["denied", "denied"]], strict=True):
        decisions = [e for e in run["events"] if "status" in e]
        assert [e["status"] for e in decisions] == expected
        assert run["verified"] and run["dispatches"] == expected.count("executed")
        assert run["spans"][-1]["name"] == "agent.run"
        if len(decisions) == 2:
            assert decisions[1]["parent"] == decisions[0]["request"]
        for token in ("msg-ops-demo", "msg-security-demo", "task_token", "Bearer "):
            assert token not in json.dumps(run)


def test_offline_agent():
    pytest.importorskip("langgraph.graph")
    pytest.importorskip("opentelemetry.sdk")
    raw = subprocess.check_output(
        [sys.executable, "-X", "utf8", "examples/agent_lab.py", "replay"], cwd=ROOT, timeout=90
    )
    check_effects(json.loads(raw))


def test_http_telemetry_is_bounded():
    pytest.importorskip("opentelemetry.sdk")
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )
    from starlette.applications import Starlette

    reader = InMemoryMetricReader()
    meters = MeterProvider(metric_readers=[reader])
    exporter = InMemorySpanExporter()
    traces = TracerProvider()
    traces.add_span_processor(SimpleSpanProcessor(exporter))
    client = TestClient(
        GatewayTelemetry(Starlette(), tracer=traces.get_tracer("test"), meter=meters.get_meter("test"))
    )
    assert client.get("/sensitive?key=private", headers={"Authorization": "secret"}).status_code == 404
    labels = {"http.route": "other", "http.response.status_code": 404}
    assert exporter.get_finished_spans()[0].attributes == labels
    metrics = reader.get_metrics_data().resource_metrics[0].scope_metrics[0].metrics
    assert {m.name for m in metrics} == {"gateway.http.requests", "gateway.http.duration"}
    assert all(m.data.data_points[0].attributes == labels for m in metrics)
    meters.shutdown()
    traces.shutdown()
