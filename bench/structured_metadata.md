# Structured metadata on the same 48 transfer tasks

The [earlier set](attribute_transfer.md) only provided text. We simulated an
index by manually annotating the visible results and separately recording
the distinguishing requirements from each request. The [fixture](fixtures/structured_metadata.jsonl)
lists documents in order of first appearance. The runner binds them to
opaque IDs before comparison. Neither target labels nor model selections
enter the review. The examples and their previous errors were already known.

Each cell gives correct / wrong / no dispatch after the original correction.

| Scope and selection | Original IDs | Previous text veto | Structured documents only | Structured documents and requirements |
| --- | --- | --- | --- | --- |
| Directory, optional | 33 / 12 / 3 | 33 / 8 / 7 | 32 / 7 / 9 | 33 / 0 / 15 |
| Directory, required | 34 / 13 / 1 | 34 / 7 / 7 | 33 / 6 / 9 | 34 / 0 / 14 |
| Exact file, optional | 39 / 0 / 9 | 39 / 0 / 9 | 38 / 0 / 10 | 39 / 0 / 9 |
| Exact file, required | 39 / 0 / 9 | 39 / 0 / 9 | 38 / 0 / 10 | 39 / 0 / 9 |

**Source only** keeps the frozen request extractor and conflict veto.
It additionally catches F146, where an A3 receipt was chosen instead of
a certificate. It loses F107 in every arm because the extractor maps bill
to invoice while the simulated index calls it bill. F133 still passes
because rainfall is absent from the extracted requirements. For the other
six remaining optional-ID errors the request extractor returns no fields.

**Confirmed** simulates trusted structured request fields supplied by
a form and requires every field to match. It retains every originally
correct read and suppresses all wrong ones in this replay. The effect
combines manual request annotation and strict matching. This is an upper
bound for these curated inputs. It does not show automatic understanding
of free text or performance on an unseen collection. No real index or
form was connected.

The [runner](structured_metadata.py) reuses the 96 original choices and
37 correction proposals across 576 gateway trials with SQLite and an
in-memory document store. It checks frozen inputs, original effects,
one-call budgets, correction links and unchanged offers. A reviewed
dispatch must be the same original effect or absent. No new model calls.
See the [per-case archive](results/structured_metadata.json) and
[issuer integration](../docs/TASK_AUTHORIZATION.md#import-structured-document-metadata).

~~~sh
python bench/structured_metadata.py
python -m pytest -q tests/test_structured_metadata.py bench/tests/test_structured_metadata_evidence.py
~~~
