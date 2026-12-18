# Does a second document choice prevent wrong reads?

With directory access and the option to decline, the check stopped **one
wrong read and four correct reads**. It introduced no new dispatches.
Keep this check optional. When the issuer already knows the exact file,
the original exact-file grant performed better on this set.

## Paired results

Each row contains the same 48 scenarios after the existing correction
opportunity. Each pair shows the [original ID run](document_ids.md)
followed by that run with review.

| Grant | Agent choice | Correct reads | Wrong reads | No dispatch |
| --- | --- | ---: | ---: | ---: |
| Directory | ID or NONE (primary) | 35 → 31 | 5 → 4 | 8 → 13 |
| Directory | Required ID | 36 → 30 | 8 → 4 | 4 → 14 |
| Exact file | ID or NONE | 36 → 32 | 0 → 0 | 12 → 16 |
| Exact file | Required ID | 39 → 33 | 0 → 0 | 9 → 15 |

The primary comparison stopped D04, where the agent had picked a return
instead of the requested dispatch document. The reviewer declined I08,
I10 and C05 and chose a different document in C06. Those four original
reads were correct. With mandatory IDs, review additionally stopped
wrong reads I03, I11 and C01 and lost correct reads E04 and E08.

Both directory variants still opened the same four wrong documents.
In D11, E11 and C11 the requested record was absent from the results.
In C04 both selections favored the pre-replacement reading despite the
request for the reading taken after the lamps were replaced. All four
were permitted siblings. Agreement between two calls to the same model
does not establish that the choice matches the request.

## Method and evidence

The [plan](document_intent_plan.md) reuses the known PL/EN
[fixtures](fixtures/task_holdout.psv). This is a development comparison.
We froze the agents' first choices and corrections and collected 48 fresh
reviews with local Qwen 3.5 4B, seed 17, temperature zero, thinking off.
Each reviewer invocation received the original request, visible results
with opaque IDs and the ID-or-NONE schema, without the prior choice, task
grant or answer key. Its verdict applied across both agents and grants.
The exact-file control uses the target only on the issuer side.

The runner replays both original archives, checks equality with their
recorded effects and issues reviewed tasks via the same HTTP interface.
Across the 192 reviewed trials every dispatch matched an original
dispatch for that case and arm. No dispatch crossed its original scope.
The one-call limit, correction offers and submissions were unchanged.
The harness verifies task identity, budget, retry links and the audit
chain using SQLite and an in-memory upstream. Counts describe simulated
document reads. The 192 trials share 48 cases.

Replay the [raw reviews](results/document_intent.jsonl) and check the
[per-case report](results/document_intent.json) from the repository root
with the gateway and test dependencies installed.

```sh
python bench/document_intent.py --replay bench/results/document_intent.jsonl
python -m pytest -q bench/tests/test_document_intent_evidence.py
```

For a separate collection use `--live` with a fresh JSONL path and the
pinned model on local Ollama. Each response is saved immediately.
