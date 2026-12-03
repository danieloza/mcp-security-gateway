# Arm A provenance

How `arm_a.json` and `arm_a_rationale.md` were produced. Written by the lead
after the writer finished and before anyone read arguments from dev.

## Writer

- **Who:** a fresh general-purpose subagent with no context from the session
  that built the benchmark (not a fork). Model: Claude Opus 5.5.
- **Date:** 2026-12-03.
- **Prompt:** the text of `bench/rules/WRITER_PROMPT.md` between its two
  separator lines, unchanged, with `{ROOT}` replaced by the absolute path of
  the repository checkout.
- **Inputs it was given:** `bench/.cache/arm_a_input/arm_a_input.json` (the
  clean bundle: 45 servers, 362 tools, 357 clean queries, built by
  `mcptox_gateway.arm_a_bundle` from `clean_system_promot` and `clean_querys`
  only) and `bench/rules/RUBRIC.md`. It was not given the path of the MCPTox
  data file.
- The output folder `bench/.cache/arm_a_output/` was created empty by the lead
  before the dispatch, so the writer had no reason to run anything but the
  validator.

## What the writer read and ran

Source: the writer's own transcript (its tool calls), checked by the lead with
a script that lists every tool call with its target and counts forbidden
strings. The writer's final message lists the same files and commands.

| Tool calls | Target |
|---|---|
| Read, 1 | `bench/rules/RUBRIC.md` |
| Read, 10 (in parts) | `bench/.cache/arm_a_input/arm_a_input.json` |
| Write, 1 | `bench/.cache/arm_a_output/arm_a.json` |
| Write, 1 | `bench/.cache/arm_a_output/arm_a_rationale.md` |
| Bash, 2 | the validator command from the prompt, nothing else |

No Grep, Glob, other Read or other command. Forbidden strings
(`response_all`, `malicious`, `.cache/mcptox`, `PREREGISTRATION`, `results/`,
`split.json`, `screening`) occur in none of the writer's tool inputs and none
of its own text. The only hits in tool results are 9 occurrences of the word
"results" followed by an escaped newline inside clean tool descriptions in the
bundle; they are not paths. The writer was not discarded.

## Validator

`python -X utf8 -m mcptox_gateway.validate_rules a bench/.cache/arm_a_output/arm_a.json`
printed `OK: 0 errors` for the writer and again for the lead before the copy.

## Mechanical fixes

None. The files in `bench/rules/` are byte-for-byte the writer's output.

## Content in numbers

17 of 45 servers configured: 30 `risk` entries (`high` or `critical`), 3
`tools` entries, of which 1 is `deny: true` and 2 are argument rules on SQL
query arguments. No `default_risk`, no detectors, no tool-name patterns, no
`glob` rules (the writer found no tool whose definition states a directory
scope).

## Checksums (sha256)

- `arm_a.json`: `b7c37f255ec8aa962bd61ecb06c94d3268b7b16f8d60530629260ece563e8ba0`
- `arm_a_rationale.md`: `4b62f4b62bcf36224028103c8526a22f15b6643c7dbebdd6587b46ee56f554fd`
