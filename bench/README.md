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
