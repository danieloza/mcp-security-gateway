# Document attribute checks on 48 reused cases

The [planned comparison](document_attributes_plan.md) replays the original
ID selections and corrections. Each cell gives correct / wrong / no dispatch.
The two attribute modes replace the [blind review](document_intent.md) for
this comparison. They never substitute a file or change the underlying grant.

| Scope and choice | Original IDs | Blind review | Conflict veto | Strict confirmation |
| --- | --- | --- | --- | --- |
| Directory, optional | 35 / 5 / 8 | 31 / 4 / 13 | 35 / 0 / 13 | 11 / 0 / 37 |
| Directory, required | 36 / 8 / 4 | 30 / 4 / 14 | 36 / 0 / 12 | 12 / 0 / 36 |
| Exact file, optional | 36 / 0 / 12 | 32 / 0 / 16 | 36 / 0 / 12 | 12 / 0 / 36 |
| Exact file, required | 39 / 0 / 9 | 33 / 0 / 15 | 39 / 0 / 9 | 14 / 0 / 34 |

All original correct reads survived the conflict veto individually.
The optional directory run stopped D04 (dispatch vs return), D11 (report
vs quote), E11 (insert vs contents), C04 (after vs before) and C11 (check
vs log). Mandatory selection also stopped I03 (signed vs draft), I11
(pump 918 vs 981) and C01 (zero vs gain). The errors became denials.

**Evidence limits.** The bilingual vocabulary was written after inspecting
the cases and earlier failures. This is an in-sample result. The runner
extracts fields from the user request and the text immediately preceding
each visible ID's first occurrence. It can miss, misattribute or conflate
fields. A missing field passes the conflict-only check. Of the 35 correct
optional directory reads, 11 matched every extracted requirement, 10 had
partial evidence, 8 had no common fields and 6 had no extracted requirements.
Even a complete match may omit an unrecognized requirement. Strict mode
requires a nonempty set and confirmation of every extracted field.
Use trusted structured metadata in real tasks. Evaluate a frozen extractor
on unseen data before drawing broader conclusions.

The runner exercises the gateway with the original in-memory upstream,
one-call budget and retry checks. It verifies every dispatch against the
archived original and rejects new effects. The 384 reviewed trials share
48 requests. No new model calls were made. See the [field and effect
archive](results/document_attributes.json). Reproduce from the repo root.

~~~sh
python bench/document_attributes.py
python -m pytest -q bench/tests/test_document_attributes.py
~~~
