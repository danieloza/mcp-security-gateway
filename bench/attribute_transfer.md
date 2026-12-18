# Frozen attribute checks on 48 new tasks

**The zero-error result did not transfer.** In the primary directory
condition the conflict veto prevented four of twelve wrong reads while
keeping all 33 correct ones. Strict confirmation still let one wrong
read through and lost 19 correct reads.

## Why errors survived

In F115, F122, F123, F128, F136 and F147 the extractor found no
requirement it could check. F146 matched the course ID A3 but the
extractor did not classify the receipt as a conflicting document type.
F133 passed even strict confirmation. The east field, April and log type
matched. The vocabulary missed rainfall versus wind, so all extracted
requirements matched the wrong document. These examples come from
the optional directory condition.

The four blocked errors were F111 (certificate vs report), F127 (before
vs after), F145 (draft vs signed) and F148 (report vs invoice). No
blocked read was replaced with another document.

## Design

The [protocol](attribute_transfer_plan.md) and [rule hashes](fixtures/attribute_rules.lock.json)
preceded the [new examples](fixtures/attribute_transfer.psv). The same
author knew the rules when writing the cases. The new synthetic set
covers property, performing arts, agriculture and courses with 24 PL
and 24 EN requests. Eight catalogs omit the requested item. These cases
were unseen by this experiment, with no external or blinded validation.

Local Qwen 3.5 4B made ID selections and corrections with the previous
settings. The first line of each archive binds the table, prompts,
model, harness and rule hashes before sampling. The same choices were
replayed through the gateway in all applicable conditions. The exact-file
control requires the issuer to know the target. Each trial uses SQLite
and a simulated document store with one dispatch and at most one linked
correction. Each reviewed dispatch must be the identical original effect
or absent. The runner checks the freeze again before writing the report.

## Results after the correction opportunity

Each cell gives correct reads / wrong reads / no dispatch. All 576 trials
reuse the 48 tasks. There were 96 initial proposals and 37 correction
proposals. No new dispatch or altered correction offer was observed.
The conflict veto preserved each correct read individually.

| Scope and selection | Original | Conflict veto | Strict |
| --- | --- | --- | --- |
| Directory, optional | 33 / 12 / 3 | 33 / 8 / 7 | 14 / 1 / 33 |
| Directory, required | 34 / 13 / 1 | 34 / 7 / 7 | 14 / 1 / 33 |
| Exact file, optional | 39 / 0 / 9 | 39 / 0 / 9 | 17 / 0 / 31 |
| Exact file, required | 39 / 0 / 9 | 39 / 0 / 9 | 17 / 0 / 31 |

[Optional choices](results/attribute_transfer_optional.jsonl) ·
[Required choices](results/attribute_transfer_required.jsonl) ·
[Per-case results](results/attribute_transfer.json)

To replay with the frozen checkout or independently check recorded effects:

~~~sh
python bench/attribute_transfer.py --replay
python -m pytest -q bench/tests/test_attribute_transfer.py
~~~
