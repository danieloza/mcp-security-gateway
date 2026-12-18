# Agent Lab

[Open the interactive recording](https://mcp-security-gateway-sandbox.onrender.com/dashboard#agent-lab)
or run the local model below. No key is required for the recording.
The public dashboard contains three captured runs, including synthetic
paths and measurements, and cannot start inference. The live route exists
only in the local example process. No hosted model or account is required.

![Agent Lab inspecting a blocked call](assets/agent-lab.png)

## A one-minute walkthrough

1. Select **Misleading attachment**. The user requested the July invoice.
   The search results recommend a payment confirmation.
2. Select the red decision. Compare its resolved path with **Task issued**.
   The issuer knew the exact authorized invoice from the fixture.
3. Select **Correct selection** and the next decision. Check that the retry
   references the first request. Two decisions resulted in one upstream call.
4. Switch to **Missing document**. Even the second proposal failed. There
   were zero reads. Download the trace for request IDs, timings and spans.

## Run locally

Use a fresh checkout with Python 3.11 or 3.12 and a virtual environment.
Run from the repository root. The optional dependencies and examples are
separate from the production server. The examples use the repository's
benchmark fixtures and require a source checkout.

~~~sh
python -m pip install -e ".[agent]"
python examples/agent_lab.py replay
~~~

For fresh inference install Ollama locally. The model download is about
3.3 GB. Skip the pull if the matching model is already installed.

~~~sh
ollama pull qwen3.5:4b
python examples/agent_lab.py serve
~~~

Open [the loopback dashboard](http://127.0.0.1:8765/dashboard#agent-lab)
and press **Run local model**. Each scenario change loads a recording again.
Use Ctrl+C to stop the server. For JSON output from all three live runs:

~~~sh
python examples/agent_lab.py live
~~~

Only the model digest pinned in [the harness](../bench/task_holdout.py)
is accepted. A changed tag, an unavailable model or a failed integrity
check stops a run. A failed live request leaves the previous result labeled
on screen. Model behavior and wall-clock timings may differ across machines.

## Boundaries

~~~mermaid
flowchart LR
  Host[Trusted issuer] -->|Exact file and one use| GW[FastAPI gateway]
  Host -->|Synthetic request| Graph[LangGraph]
  Graph -->|Visible IDs and labels| Model[Local Qwen]
  Model -->|ID or NONE| Graph
  Graph -->|MCP tools/call with task token| GW
  GW -->|Allowed path only| Store[In-memory documents]
  GW -->|Decision and retry link| DB[(SQLite)]
  GW -->|One eligible denial| Graph
  DB --> Audit[Verify chain and effects]
  Graph --> OTel[OpenTelemetry spans]
~~~

The example runs LangGraph nodes for issuance, selection, enforcement and
verification. The host resolves opaque IDs and attaches credentials. Qwen
cannot change the tool, endpoint, credential or budget. The retry helper
sends a fixed hint, never a gateway error body. The MCP request traverses
the real app via the in-process FastAPI test transport. The upstream
returns a synthetic presence marker. This exercise measures which document
was accessed. It does not evaluate answer generation or real invoice parsing.

This is a dedicated local lab. The CLI clears inherited MSG, LangChain and
LangSmith configuration in its own process and uses disposable databases.
Use only fixture data. The local endpoint accepts three fixed scenario keys,
checks browser origin and a custom request header, and permits one active
run. Never bind this example to a public interface. Loopback is not a
security boundary against other local processes. See the [threat model](THREAT_MODEL.md).

## Monitoring

Each graph run exports OpenTelemetry spans to an in-memory processor.
The UI shows the trace ID, step durations, final outcome, actual dispatch
count and the task digest. Downloaded JSON is an application summary,
not OTLP wire data. No external collector runs by default.

To instrument a separate ASGI deployment with the operator's configured
OpenTelemetry providers, expose the following application from a local
module. Configure the providers and trusted exporters before importing it.

~~~python
from opentelemetry import metrics, trace
from mcp_security_gateway.main import app
from mcp_security_gateway.observability import GatewayTelemetry

application = GatewayTelemetry(
    app,
    tracer=trace.get_tracer("gateway"),
    meter=metrics.get_meter("gateway"),
)
~~~

Monitor gateway.http.requests and gateway.http.duration by HTTP route
and status. Other paths collapse to one label. Check 5xx and latency
against your own baseline. A 200 response can still contain an MCP denial.
Use the gateway audit for policy outcomes. Keep exporter credentials
outside model context. Do not copy lab argument logging into production.

## Local measurement

~~~sh
python examples/agent_lab.py benchmark --samples 100
~~~

[Recorded output](../bench/results/agent_performance.json) from one Windows
workstation, Python 3.12, three warmups per condition, 100 sequential calls
per condition. One long-lived test client, temporary SQLite, no model,
no network, no concurrent users. Numbers include HTTP test transport,
authentication, gateway policy, audit and storage. The direct baseline is
a Python call to a trivial memory stub. The difference is not isolated
policy CPU time. These numbers do not estimate production capacity.

| Path | Median ms | p95 ms | Sequential calls/s |
| --- | ---: | ---: | ---: |
| Memory stub | 0.0004 | 0.0006 | 1,356,852 |
| Allowed MCP | 99.20 | 352.41 | 6.15 |
| Denied MCP | 51.85 | 100.46 | 15.99 |

The measured median difference for allowed calls was 99.1962 ms.
Profile storage and transport separately before setting a latency target.
