# Request extraction and one clarification round

With simulated answers the gateway retained all original correct reads
and made zero wrong reads on these 48 known requests. Automatic extraction
alone blocked many correct reads. This is a result for a curated catalog,
a known set of prompts and idealized answers. There was no live user study.

## Paired effects

Each cell gives correct / wrong / no dispatch. The original columns use
the same initial choices and the same eligible correction in all modes.

| Grant and ID selection | Original | Automatic only | With simulated answers |
| --- | --- | --- | --- |
| Directory, optional | 33 / 12 / 3 | 11 / 0 / 37 | 33 / 0 / 15 |
| Directory, required | 34 / 13 / 1 | 12 / 0 / 36 | 34 / 0 / 14 |
| Exact file, optional | 39 / 0 / 9 | 15 / 0 / 33 | 39 / 0 / 9 |
| Exact file, required | 39 / 0 / 9 | 15 / 0 / 33 | 39 / 0 / 9 |

The assisted check can only veto an existing choice. It cannot replace a
wrong document with the right one. An unanswered task counts as no dispatch.
The harness submits blocked attempts under an empty match list to check
gateway enforcement. The interactive host should stop before issuance.

## Cost to the user

20 requests needed no follow-up. 24 required one field and 4 required two.
This corresponds to 28 clarification rounds across 48 tasks (58.3%).
Of 78 fields, 46 had a value and an exact nonempty supporting substring.
Eight were null. Fifteen had a value but empty evidence. Eight more
contained extra quotation marks and one had other nonmatching evidence.
Question counts therefore include model formatting failures. The
literal substring check cannot prove semantic correctness.

## Method and limitations

The [plan](requirements_plan.md) reuses the [structured index](structured_metadata.md).
Local Qwen 3.5 4B made one fresh extraction per task with seed 17,
temperature zero, thinking off and a constrained JSON response. It saw the
request and the union of canonical values per field. The curated field names
and vocabulary provide strong hints. No document IDs, combinations, grant,
agent selection or expected answer were in that input. Both conditions
used the same raw extraction. Only missing fields received simulated answers
from the earlier manual annotations. Accepted values were left untouched.

The [runner](requirements.py) uses the frozen transfer harness. Its internal
conflict and strict slots represent automatic and assisted reviews here.
Both enforce strict matching of all fields to a single candidate. Across
576 gateway trials with SQLite and a mock upstream, each reviewed effect
must equal the original effect or be absent. The trials share 48 cases.
No additional agent tools, dispatch budget or retry opportunities were added.

[Raw extraction archive](results/requirements.jsonl) ·
[Questions and effects](results/requirements.json) ·
[Host integration](../docs/TASK_AUTHORIZATION.md#extract-requirements-and-clarify-missing-fields)

~~~sh
python bench/requirements.py --replay
python -m pytest -q tests/test_requirements.py bench/tests/test_requirement_evidence.py
~~~
