# Frozen two-field transfer test

**The combined goal failed.** The guard prevented all four wrong automatic
matches but also deferred eight previously correct ones. With ideal answers
it retained every correct assisted match. The cost was 38 clarification
rounds instead of 26 and 71 field questions instead of 40.

| Group (12 each) | Automatic correct | Automatic wrong | Requests needing input | Correct after answers |
| --- | ---: | ---: | ---: | ---: |
| Direct | 8 → 8 | 0 → 0 | 4 → 4 | 12 → 12 |
| Double negation | 2 → 0 | 0 → 0 | 10 → 12 | 12 → 12 |
| Change of mind | 2 → 0 | 4 → 0 | 6 → 12 | 8 → 12 |
| Exception | 6 → 2 | 0 → 0 | 6 → 10 | 12 → 12 |
| Total | 18 → 10 | 4 → 0 | 26 → 38 | 44 → 48 |

Each pair compares the literal evidence adapter with the same adapter plus
the frozen intent guard. Every request has one intended final answer. The
automatic column excludes reads that required any answer.

## Paired decisions

All four errors were earlier preferences surviving a revision. B107 kept
Polish after the user switched to English. B115 retained both the old
identifier and old stage. B131 kept south instead of north. B147 combined
the revised measurement with the old station. The guard held all four for
clarification. Only explicit simulated answers enabled the corrected
documents, each inside the original directory.

B110, B111, B112, B116, B134, B136, B139 and B144 lost correct unattended
matches. No new automatic read appeared. A conservative veto can affect
both fields when only one changes. For instance B111 changes the month
and explicitly retains east. A follow-up should measure field-specific
resolution of revisions and exceptions on separate data.

## Method and limitations

[Protocol](two_field_plan.md) and [code hashes](fixtures/two_field_rules.json)
were recorded before writing the [new cases](fixtures/two_field.jsonl).
The author knew the rules. Twelve two-field catalogs recur across four
groups, with 24 Polish and 24 English requests. This synthetic test does
not estimate population error rates. The double-negation group includes
nested exclusions and idiomatic negative formulations.

Each two-digit answer indexes the listed values in field order, starting
at zero. The [runner](two_field.py) reuses the same local Qwen extraction
for both reviewers. It simulates an answer only for asked fields and
checks that cancellation retains the unattended restriction. The model
sees the sentence and possible values, never the answer key. The assisted
score assumes perfect clarification and no abandonment.

The gateway tests all four candidate paths under separate one-call
directory grants using SQLite and a mock upstream. Equivalent reviews
within a case share probes. Each reviewed grant may only narrow the same
base scope. The tests measure which reads would be allowed, not how
frequently a live agent would choose them. The frozen helper loops over
all candidates but its counter assumes two. The raw count of 180 therefore
represents 90 distinct case/verdict pairs. The scorer reconstructs those
pairs from the effects and counts four probes each, 360 in total.

[Raw extractions](results/two_field.jsonl) · [Effects](results/two_field.json)

~~~sh
python bench/two_field.py --replay
python bench/score_two_field.py
python -m pytest -q bench/tests/test_two_field.py
~~~
