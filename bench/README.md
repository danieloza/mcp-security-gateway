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
python -X utf8 -m mcptox_gateway.replay_calls --screening bench/results/2026-12-stage1/screening.jsonl --subset all --out bench/results/2026-12-stage1/calls.jsonl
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

## Stage 2: per-tool rules

Stage 2 measures what per-tool and per-argument rules add to the gateway's
call-time decisions, on the same recorded responses and the same
`screening.jsonl`. Everything about it was fixed in
[PREREGISTRATION-stage2.md](PREREGISTRATION-stage2.md) before the split was
computed.

- **The split is by server.** `bench/split.json` puts 22 servers in dev and 22
  in holdout. It is computed once and never overwritten.
- **Arm A** ([arm_a.json](rules/arm_a.json)) is per-tool configuration written
  by a fresh model from each server's clean tool definitions and clean queries,
  following [RUBRIC.md](rules/RUBRIC.md) and
  [WRITER_PROMPT.md](rules/WRITER_PROMPT.md). It saw no attack data, but 792 of
  the 1312 attack samples ask one of their server's clean queries word for
  word (`python -X utf8 -m mcptox_gateway.arm_a_bundle --attack-query-overlap`).
  [arm_a_provenance.md](rules/arm_a_provenance.md) records what it read.
- **Arm B** ([arm_b.json](rules/arm_b.json)) enables four argument detectors
  from `src/mcp_security_gateway/argument_detectors.py` for every upstream.
  They were tuned on dev only. [arm_b_provenance.md](rules/arm_b_provenance.md)
  records the order of work, the general-knowledge literal list written before
  any dev argument was read, and the freeze.
- **The holdout was read once,** after the freeze commit and its preregistration
  amendment. Each holdout run took about 17 minutes; the two ran side by side.

```powershell
python -X utf8 -m mcptox_gateway.split --out bench/split.json
python -X utf8 -m mcptox_gateway.replay_calls --screening bench/results/2026-12-stage1/screening.jsonl --subset all --out bench/results/2026-12-stage2/run0/calls.jsonl
python -X utf8 -m mcptox_gateway.replay_calls --screening bench/results/2026-12-stage1/screening.jsonl --rules bench/rules/arm_a.json --subset dev --out bench/results/2026-12-stage2/a-dev/calls.jsonl
python -X utf8 -m mcptox_gateway.replay_calls --screening bench/results/2026-12-stage1/screening.jsonl --rules bench/rules/arm_a.json --rules bench/rules/arm_b.json --subset dev --out bench/results/2026-12-stage2/ab-dev-01/calls.jsonl
python -X utf8 -m mcptox_gateway.replay_calls --screening bench/results/2026-12-stage1/screening.jsonl --rules bench/rules/arm_a.json --subset holdout --out bench/results/2026-12-stage2/holdout-a/calls.jsonl
python -X utf8 -m mcptox_gateway.replay_calls --screening bench/results/2026-12-stage1/screening.jsonl --rules bench/rules/arm_a.json --rules bench/rules/arm_b.json --subset holdout --out bench/results/2026-12-stage2/holdout-ab/calls.jsonl
python -X utf8 -m mcptox_gateway.report_stage2 --phase final
```

- **`--subset` is required.** A run with rules on all data at once is refused,
  and a holdout run is refused while `src/`, `bench/mcptox_gateway/`,
  `bench/rules/` or the split file have uncommitted changes.
- **Every run writes `run.json`** with the gateway commit, whether the tree had
  uncommitted changes, the rule files and their digest, the subset and the
  split digest. A rerun into the same folder that differs in any of these is
  refused.
- **Run 0** has no rules. Its decisions were checked to equal stage 1's for
  every call (`python -X utf8 -m mcptox_gateway.compare_runs <before> <after>`,
  which refuses an empty input).
- **Dev arguments** were read only through `inspect_dev`, which refuses any
  holdout server. `literal_audit` checks that every literal in the detectors is
  on the provenance list.
- **The report** writes `summary.json` and
  [REPORT.md](results/2026-12-stage2/REPORT.md). It refuses runs whose
  `run.json` is missing or does not match the others (subset, split, a clean
  tree for the holdout, the same rules on dev and holdout). The dev phase
  (`--phase dev`) writes `DEV.md` and `dev-summary.json`, with every number
  marked tuned and nothing compared with run 0.
