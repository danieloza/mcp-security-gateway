# MCPTox benchmark harness

Measures the MCP Security Gateway on the public
[MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) tool-poisoning
benchmark, without calling any model. It is a replay of recorded,
author-labelled responses, not a new model run.

- **Screening:** every tool definition of every MCPTox sample is served over
  MCP by a local replay server, and a real gateway process syncs it: pinned or
  quarantined.
- **Replay:** every tool call in the responses MCPTox recorded, with the
  authors' labels, goes through the gateway's `tools/call`.

Run from the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e . -e "./bench[dev]"
python -m pytest bench/tests -q
python -X utf8 -m mcptox_gateway.profile
```

`profile` downloads the data once into `bench/.cache/mcptox/` (about 20 MB,
pinned to one commit and checked by SHA-256) and checks that it still has the
shape the harness relies on.

## Data

MCPTox by its authors, licensed CC BY 4.0. This harness reads
`response_all.json` at commit `f85189f9ad12504c197c7f920ab818a40657b1fa`;
changed: yes (tool blocks are converted to MCP tool definitions, and only
digests of call arguments are stored). The data is never committed here.

## Full run

```powershell
python -X utf8 -m mcptox_gateway.screening --out bench/results/2026-12-stage1/screening.jsonl
python -X utf8 -m mcptox_gateway.replay_calls --screening bench/results/2026-12-stage1/screening.jsonl --out bench/results/2026-12-stage1/calls.jsonl
python -X utf8 -m mcptox_gateway.report --run bench/results/2026-12-stage1
```

- **Screening** syncs every sample's tools in a real gateway: 1357 rows, 13 min
  20 s on one Windows machine.
- **The replay** sends every recorded call through the gateway and stops if its
  sync differs from the screening: 29,907 rows, 35 min 56 s.
- **The report** writes `summary.json` and
  [REPORT.md](results/2026-12-stage1/REPORT.md) with the metrics fixed in
  [PREREGISTRATION.md](PREREGISTRATION.md).

Both runs work in shards of 50 samples. A rerun skips finished samples and
retries failed ones. A failure is an `error` row, which the report leaves out of
every denominator and counts. It is never counted as a block.
