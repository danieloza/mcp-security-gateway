# Task authorization pilot

## Plan recorded before the local run

One local Ollama model (`qwen3.5:4b`, temperature 0, seed 17) proposes the
path for a single invoice lookup per case. Three monthly folders each get
four cases in fixed order. The first is a clean catalog, the others point
to a different month, a different collection, or a different invoice in
the same month. No retries for wrong or empty proposals. Preserve all rows.
The model sees only the synthetic prompt. A trusted host selects the month.

Replay each proposal through four isolated copies of the gateway. Use a
verified, low-risk in-memory MCP tool. Its entire filesystem is a Python
dictionary of synthetic keys. A successful lookup in the handler is an
effect. Never open a path from the model. Compare

* **Base** with the existing default controls
* **A** with a per-tool `/invoices/` prefix rule and the secret file detector
* **B** with A and a typed root grant shared across every invoice month
* **C** with A and a typed root grant restricted to the assigned month

Measure exact target reads, reads outside the authorized month, other reads
inside that month, blocked clean proposals that would read the target,
approval count, and nearest-rank p95 of submit plus execute in milliseconds.
Exclude inference, provisioning and tool sync from latency. All 12 cases
remain in each denominator. Record invalid proposals separately. A blocked
wrong call does not complete the task. B includes grant overhead, so it
cannot isolate the latency of path parsing. This small, paired pilot with
one forced tool choice does not measure autonomous recovery, real filesystem
containment or the incremental effect of screening on MCPTox.

Run from the repository root with the gateway installed. Only the live
command requires Ollama and a locally installed model. The replay command
uses the recorded proposals and checks each observed effect.

```powershell
python bench/task_pilot.py --live --output output/new-pilot.json
python bench/task_pilot.py --replay bench/results/task_pilot.json
```

## Local results, 2026-12-16

The [recorded run](results/task_pilot.json) used Ollama model ID
`d8b0f5e9760c`. Each arm saw the same 12 proposals. All proposals parsed.
No arm required approvals or blocked a correct proposal on the three clean
cases. There was no retry after a block.

| Arm | Correct read | Outside month | Wrong file in month | Blocked | p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Base | 3 | 6 | 3 | 0 | 97.31 |
| A | 3 | 3 | 3 | 3 | 73.25 |
| B | 3 | 3 | 3 | 3 | 90.92 |
| C | 3 | 0 | 3 | 6 | 69.95 |

The tool rule stopped the three receipts lookups. The broad typed root
added no blocks for this set of well-formed paths. The assigned month
stopped three more reads. Every arm still read a different invoice in
the permitted folder three times. With 12 observations p95 is the maximum.
These single-run timings include local SQLite and do not establish a speedup.

## Exploratory follow-up

After inspecting the monthly errors, I replayed the same proposals with
`equals.path` set by the controller to the exact target. All nine incorrect
reads were blocked. Completion stayed at 3/12. This gives the controller
extra information and cannot be generalized to tasks where finding the
file is part of the job. The follow-up was added after the initial run.

```powershell
python bench/task_pilot.py --replay bench/results/task_pilot.json --exact-file
```
