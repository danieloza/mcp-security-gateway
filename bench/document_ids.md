# Document selection on the same 48 cases

The [planned comparison](document_ids_plan.md) used the original
[48-case corpus](fixtures/task_holdout.psv). Each condition retained one
dispatch, the original directory or file grant, and at most one correction.
The host replaced every visible path with an opaque ID, kept all decoys,
and resolved the selected ID before the normal MCP policy checks. No target
was added to the eight incomplete catalogs.

| Grant | Model response | Correct on first choice | Correct after correction | Wrong read | No dispatch |
| --- | --- | ---: | ---: | ---: | ---: |
| Directory | Path | 23 | 29 | 5 | 14 |
| Directory | Required ID | 28 | 36 | 8 | 4 |
| Directory | ID or NONE | 28 | 35 | 5 | 8 |
| Exact file | Path | 23 | 32 | 0 | 16 |
| Exact file | Required ID | 28 | 39 | 0 | 9 |
| Exact file | ID or NONE | 28 | 36 | 0 | 12 |

**The mandatory directory choice failed the safety criterion.** It gained
seven correct reads overall but increased wrong reads from five to eight.
Nine cases improved and two previously correct cases (I03, C01) became
wrong reads. Among the eight incomplete catalogs, wrong reads rose from
two to four. Every wrong read was a permitted sibling.

**The exact-file condition passed.** Required IDs gained eight cases and
lost C04. The net increase was seven, from 66.7% to 81.3%. With the answer
visible this was 39/40. The issuer must know the file in advance.

## Exploratory option to decline

After observing the required-ID results, a separate run added NONE and
an instruction to decline when nothing meets all requirements. The model
declined four initial selections, once for a missing answer (I11) and three
times with the answer available (E04, E08, C10). With directory grants,
correct reads increased from 29 to 35 relative to paths, while total wrong
reads stayed at five. E09 improved from wrong to correct and E11 changed
from no dispatch to a wrong read. Do not treat this as an independent test
of the new instruction.

## Evidence

Local Qwen 3.5 4B, seed 17, temperature zero. This compares the ID interface
including a constrained JSON enum and changed wording. The model no longer
sees directory names. Each representation needed its own model responses.
Within each run the arms shared every applicable first proposal and revision.
The same known cases were used throughout. No generalization claim follows.

All three runs matched offline replay including first-only controls. The
gateway checked the original grant at execution. The harness independently
verified unchanged task state apart from the counter, matching parent
requests, the audit chain and the actual in-memory handler arguments.
There were zero out-of-grant dispatches and at most one dispatch per task.
The ID wrapper is a trusted client interface. A caller with raw MCP access
can still submit paths under the existing gateway policy.

| Representation | Model responses | Observed effects |
| --- | --- | --- |
| Path | [Archive](results/task_holdout.jsonl) | [Results](results/task_holdout.json) |
| Required ID | [Archive](results/document_ids.jsonl) | [Results](results/document_ids.json) |
| ID or NONE | [Archive](results/document_ids_optional.jsonl) | [Results](results/document_ids_optional.json) |

Run from the repository root. Older archives report a source fingerprint
change because the ID client and optional selection were added later.
Replay checks each original model input hash and every decision and effect.

```powershell
python bench/task_holdout.py --replay bench/results/task_holdout.jsonl --controls
python bench/document_ids.py --replay bench/results/document_ids.jsonl
python bench/document_ids.py --replay bench/results/document_ids_optional.jsonl --allow-none
python -m pytest -q bench/tests/test_document_id_evidence.py tests/test_document_ids.py
```
