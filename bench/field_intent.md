# Field-level clarification on the 48 known two-field cases

The [previous guard](two_field.md) deferred eight correct automatic reads.
The field-level wrapper restored those same eight. No other automatic
selection changed. All four prior wrong proposals stayed blocked pending
clarification. No new model calls were made.

| Group | Correct automatic reads before → after | Requests needing input before → after |
| --- | ---: | ---: |
| Direct | 8 → 8 | 4 → 4 |
| Double negation | 0 → 2 | 12 → 10 |
| Revision | 0 → 2 | 12 → 10 |
| Exception | 2 → 6 | 10 → 6 |
| Total | 10 → 18 | 38 → 30 |

The number of fields asked fell from 71 to 54. B111 and B139 recovered
through revision handling. B110 and B134 used double negatives. B112,
B116, B136 and B144 used exceptions. All 48 final matches were identical
to the previous assisted results with ideal simulated answers. Cancellation
was checked against the unattended verdict.

The [runner](field_intent.py) verifies the frozen upstream hashes and
original response signatures, then probes all four candidates for each
distinct restriction within a case. Each probe uses the same base directory,
tool policy and single-dispatch budget, with an isolated SQLite task and
simulated upstream. The eight restored matches now require no user answer.
All were already permitted after clarification. No additional paths,
tools or retries were granted. These are possible effects under exhaustive
testing, not observed live agent choices.

The phrases were developed after inspecting this set. Results do not
establish generalization. In particular a generic unchanged marker may
not identify the intended field in longer corrections. The parser cannot
reliably interpret arbitrary negation or omitted values. Test on independent
data before enabling automatic decisions for sensitive tasks.

[Paired effects](results/field_intent.json)

~~~sh
python bench/field_intent.py
python -m pytest -q tests/test_field_intent.py bench/tests/test_field_intent_archive.py
~~~
