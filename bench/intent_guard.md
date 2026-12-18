# Intent guard on the 48 known stress cases

The [previous stress test](clarification_stress.md) allowed five premature
reads. The guard held all five for clarification. All 15 correct unattended
matches survived. Questions increased from 28 to 33. With simulated answers
the safely resolved count increased from 43 to 48. Cancellation retained
the blocked decision.

| Group of 12 | Questions before → after | Premature reads before → after | Correct automatic matches |
| --- | --- | --- | --- |
| Clear | 2 → 2 | 0 → 0 | 10 |
| Negation | 7 → 7 | 0 → 0 | 5 |
| Ambiguous | 11 → 12 | 1 → 0 | 0 |
| Contradictory | 8 → 12 | 4 → 0 | 0 |

Only N120, N128, N136, N139 and N148 changed. For N120, N136 and N139
the simulated answer selected a different candidate within the existing
directory. This required an explicit answer. The guard never picks a
replacement itself. The other two eventual answers happened to agree with
the premature selection.

The [runner](intent_guard.py) reused the exact archived model outputs,
catalogs and original evaluation code. It compared both candidates under
separate one-call directory grants in SQLite with a simulated upstream.
Identical reviews shared probes within a case. All 168 probes respected
the existing restrictions. These measure possible reads, not agent choice
frequencies. [Per-case effects](results/intent_guard.json).

The rules and bilingual aliases were developed after inspecting this set.
The benchmark covers single-field requests. Complex negation, paraphrases
and relationships between fields need independent testing.

~~~sh
python bench/intent_guard.py
python -m pytest -q tests/test_intent_guard.py bench/tests/test_intent_guard_archive.py
~~~
