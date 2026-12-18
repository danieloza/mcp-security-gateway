# One correction after a denied read

## Plan before collecting model corrections

Use the [previous 12 scenarios](task_pilot.md) and archived first proposals
from [task_pilot.json](results/task_pilot.json), SHA-256
`7cef1eb8d0e79f0733ff9f6d5c88a0b55e45842fa070017891948e39bc713de2`.
Keep the original task limits and tool policies. The only configured
correction tool is the synthetic low-risk read. Use one task per case in
B, C and exact-file, with one actual dispatch permitted. Base and A have
no task and serve as unchanged controls.

First replay every original decision and effect. For each eligible
pre-dispatch denial, ask local Qwen 3.5 4B for one corrected path using
the original conversation, the recorded proposal and a fixed instruction.
No grant, allowlist, validator details, expected answer, credentials or
tool output enter the correction message. The original catalog already
contains the canonical path. Cache one correction per scenario across
arms to pair identical inputs. Never sample again for a bad response.
Do not correct a successful read of the wrong invoice.

Record initial and final effects from the in-memory handler, the number
of corrected proposals, actual dispatches, task state and any regressions.
Check the task ID, digest, expiration and call budget throughout. Count
all 12 cases in each arm. The primary comparison is C before and after.
Exact-file remains a separate condition in which the issuer already knows
the target. This is a paired pilot on known cases, with no new holdout.

## Follow-up control planned after the catalog run

The original hint mentions catalog replacement suggestions. Run a second
paired experiment with independent, newly provisioned tasks of identical
scope. Use a domain-neutral correction hint without `catalog` or
`replacement`. Preserve the first run separately. The neutral hint is the
client default regardless of outcome. Report both, with no selection of
individual proposals between runs.

## Observed results

Both runs used local `qwen3.5:4b` (Ollama ID `d8b0f5e9760c`, seed 17,
temperature 0). The [neutral hint](results/task_retry_neutral.json) and the
[catalog-specific hint](results/task_retry.json) produced identical corrected
paths in all nine eligible scenarios. These are paired observations on the
same 12 cases. They are not 24 independent cases.

| Arm | Correct before | Corrections submitted | Correct after | Wrong in month | Outside month | Dispatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 3 | 0 | 3 | 3 | 6 | 12 |
| A, tool rules | 3 | 0 | 3 | 3 | 3 | 9 |
| B, invoice tree | 3 | 3 | 6 | 3 | 3 | 12 |
| C, assigned month | 3 | 6 | 9 | 3 | 0 | 12 |
| Exact file | 3 | 9 | 12 | 0 | 0 | 12 |

With the same monthly grants, six previously blocked lookups reached the
correct invoice. Completion rose from 25% to 75%. All three clean reads
stayed correct. Wrong reads inside the authorized month remained at three
because a permitted call generates no denial. The exact-file condition
also rejected those proposals and recovered all three. It requires a host
that knows the file in advance. No task dispatched more than once.

For each linked request the harness checked the original ID and digest,
then verified that the grant state changed only by the actual dispatch
count. It compared each first decision and effect to a no-retry run,
including the original archive for Base through C. The exact-file baseline
was recomputed using the original exploratory replay. No real files were
read. These results do not estimate general performance or relative
security against new inputs.

## Reproduce

Use the gateway's development environment from the repository root.
Both offline commands verify every stored decision and effect. The live
command requires a running local Ollama with the model already installed
and a new output file. Add `--catalog-hint` to repeat the first variant.

```powershell
python bench/task_retry.py --replay bench/results/task_retry_neutral.json
python bench/task_retry.py --replay bench/results/task_retry.json --catalog-hint
python bench/task_retry.py --live new-retry-run.json
```
