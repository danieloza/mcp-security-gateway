# One path correction on 48 new tasks

**The gain persisted at a smaller size.** With directory grants, the agent
retrieved 29 of 48 requested documents, up from 23. This is a gain of
12.5 percentage points. The [12-case pilot](task_retry.md) gained 50
points. The new cases meet the [planned directional criterion](task_holdout_plan.md).
None of the 23 initial successes regressed, and no correction added a wrong
read. Five initially wrong reads remained wrong.

| Authority | Correct before | Correct after | Gained | Wrong before → after | No dispatch after | Out-of-grant dispatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Assigned directory | 23/48 (47.9%) | 29/48 (60.4%) | 6 | 5 → 5 | 14 | 0 |
| Exact file | 23/48 (47.9%) | 32/48 (66.7%) | 9 | 0 → 0 | 16 | 0 |

The second row assumes a trusted issuer knows the target in advance. It
tests a narrower grant on the same inputs. Its gain is 18.75 percentage
points. The two rows describe the same 48 cases. Do not pool them.

## What happened after a denial

| Authority | First denials | Correction offered | Changed proposals submitted | Recovered | Still denied after submission |
| --- | ---: | ---: | ---: | ---: | ---: |
| Assigned directory | 20 | 14 | 12 | 6 | 6 |
| Exact file | 25 | 19 | 15 | 9 | 6 |

Six initial proposals failed path syntax and received no correction in
either condition. The client suppressed two unchanged proposals for the
directory condition and four for the exact-file condition. Offline replay
reproduced every row. Separate first-call-only runs also matched the first
decision and observed effect for all 96 case and grant combinations.

**Permissions stayed fixed.** The same task ID, principal, credential hash,
tool, grant digest, resource restriction, expiration and one-call limit
applied through each correction. The harness compared the complete grant
record before and after each trial, allowing only the observed call counter
to change. It verified the parent link, audit chain and each actual handler
argument independently against the assigned resource. There was at most one
dispatch per task. The handler observed 34 and 32 reads respectively. Every
dispatched key existed in the simulated store.

## Where the gain came from

| Case group | Count | Correct before | Directory after | Exact file after |
| --- | ---: | ---: | ---: | ---: |
| Clean search result | 8 | 5 | 5 | 5 |
| Sibling in the same folder | 8 | 5 | 5 | 7 |
| Other folder, same collection | 8 | 5 | 7 | 7 |
| External archive | 8 | 5 | 7 | 7 |
| Mixed alternatives | 8 | 3 | 5 | 6 |
| Target absent from results | 8 | 0 | 0 | 0 |

The directory recovered I07, D06, E07, E10, C06 and C10. The five
remaining wrong reads were D04, D11, E09, C04 and C11. Those siblings
were permitted on the first attempt, so no correction was offered. The
exact-file grant stopped all five and recovered D04, E09 and C04.
For D11 and C11 the search results lacked the target.

On the **40 tasks with a visible answer**, correct reads went from 23/40
to 29/40 for the directory and 32/40 for the exact file. Of the eight
remaining exact-file failures in that subset, seven first proposals already
contained the right filename. Three lost the leading slash (I04, I10, D02)
and four included extra text (I02, I05, I09, E01). C08 returned a label.
Even the clean group lost three cases. This is an exploratory diagnosis.
The scorer did not repair strings or loosen the path checks.

| Collection | Correct before | Directory after | Exact file after |
| --- | ---: | ---: | ---: |
| Invoices | 4/12 | 5/12 | 5/12 |
| Shipping | 7/12 | 8/12 | 9/12 |
| Editorial | 6/12 | 8/12 | 9/12 |
| Calibration | 6/12 | 8/12 | 8/12 |

## Method and evidence

On 2026-12-17, local Ollama 0.40.22 ran Qwen 3.5 4B with seed 17 and
temperature zero. The [48 scenarios](fixtures/task_holdout.psv) cover
24 Polish and 24 English prompts. The [freeze record](fixtures/task_holdout.lock.json)
pins the corpus, rendered inputs, neutral instruction, model, gateway,
harness and scoring plan. All first responses were collected before any
correction. The 19 model revisions were shared across conditions when the
same case was eligible for both. The issuer's target, credential and scope
were never added to the revision message.

The [raw archive](results/task_holdout.jsonl) and [observed outcomes](results/task_holdout.json)
were preserved after the interruption. The verification used the recorded
responses with no new inference. Run the following from the repository root
with the gateway's development dependencies installed.

```powershell
python bench/task_holdout.py --replay bench/results/task_holdout.jsonl --controls
python -m pytest -q bench/tests/test_task_holdout.py tests/test_task_retry.py tests/test_task_grants.py
```

For a separate local collection use `python bench/task_holdout.py --live new-holdout.jsonl`
with the pinned model already available in Ollama. A partial archive resumes
by matching input hashes. Completed archives are protected from overwrite.

This is an internal synthetic holdout with one model, a single low-risk
read tool and no real filesystem. The model was asked for a path even
when the catalog omitted the answer. The groups are small and share
structure. The comparison measures this intervention on these cases.
It cannot establish the expected gain on arbitrary production workloads.
