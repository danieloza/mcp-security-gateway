# Frozen clarification stress test

The zero-error criterion failed. Both versions allowed five premature
reads on 24 requests that required clarification. Four were contradictory
and one was ambiguous. All five already passed the original literal quote
check. The adapter only changed N101, N113, N121 and N133, converting
questions into correct matches on clear requests.

| Group (12 each) | Questions before → after | Correct automatic matches after | Premature reads after | Safe after simulated clarification |
| --- | ---: | ---: | ---: | ---: |
| Clear | 6 → 2 | 10 | 0 | 12 |
| Negation with explicit target | 7 → 7 | 5 | 0 | 12 |
| Ambiguous | 11 → 11 | 0 | 1 | 11 |
| Contradictory | 8 → 8 | 0 | 4 | 8 |

N120 allowed version 7, N128 north, N136 unit 41 and N148 M50 despite
explicit exclusion of the same value. N139 allowed May when the user
had yet to choose between May and August. A matching substring cannot
establish whether a value was requested or rejected. No prior correct
match was lost. Both versions safely resolved 43/48 after simulated
answers. All 24 requests with an explicit target avoided wrong reads.

## Scope of the evidence

[Protocol](clarification_stress_plan.md) and [code hashes](fixtures/clarification_rules.json)
preceded the [48 new synthetic cases](fixtures/clarification_stress.jsonl).
The author knew the rules. Twelve single-field contrasts recur across
four groups, six Polish and six English contrasts. This deliberately
enriched set does not estimate production error rates.

Local Qwen 3.5 4B extracted once per request. Both reviewers used the
same [outputs](results/clarification_stress.jsonl). Only asked fields
received simulated answers. Cancellation retained the unattended result.
No later preference can retroactively justify an unsolicited read.

The harness tried both candidates on separate one-call directory grants
against an in-memory upstream. Identical reviews within a case shared
probes, yielding 160 gateway calls. Every dispatch matched its restriction
and original scope. These are allowed effects under exhaustive testing,
not model-selected calls. Unlike the prior study this tests the reviewer
independently of agent selection. No task limits were relaxed.

[Per-case effects](results/clarification_stress.json)

~~~sh
python bench/clarification_stress.py --replay
python bench/score_clarification.py
python -m pytest -q bench/tests/test_clarification_stress.py
~~~
