# Fewer clarification rounds on the same 48 requests

The optional [issuer adapter](../src/mcp_security_gateway/issuer/evidence.py)
recovered evidence for 20 of the 32 previously unresolved fields.
Requests requiring user input fell from 28/48 to 12/48 (58.3% to 25%).
All twelve remaining requests needed one field each. Eight had no proposed
value. The others were F112, F119, F121 and F126. In particular, the
adapter did not accept gallery for costume sketches or irrigation for a
planting map. Both would have been unsafe to accept on model output alone.

| Scope and agent choice | Correct without answers, old → new | Correct with simulated answers, old → new | New wrong reads, automatic / assisted |
| --- | --- | --- | --- |
| Directory, optional | 11 → 24 | 33 → 33 | 0 / 0 |
| Directory, required | 12 → 25 | 34 → 34 | 0 / 0 |
| Exact file, optional | 15 → 28 | 39 → 39 | 0 / 0 |
| Exact file, required | 15 → 28 | 39 → 39 | 0 / 0 |

All other trials ended without dispatch. Avoiding a question does not
guarantee a read. The requested item may be absent or the agent may
decline or select an incompatible item.

The [runner](literal_evidence.py) checks the original frozen inputs and
reuses every [raw extraction](results/requirements.jsonl), ID choice
and correction without model calls. First it verifies the original questions.
Then it applies the adapter before the same strict reviewer. Earlier manual
answers are available only for fields still unresolved. The runner requires
identical assisted document restrictions for every task and compares each
assisted effect with the [prior replay](requirements.md). Automatic reads can
now occur earlier within those same constraints. Each original grant,
one-dispatch cap, tool, retry link and audit check remains in force.

The phrase list was developed after inspecting this known bilingual set.
The 576 gateway trials share 48 synthetic tasks with curated metadata and
simulated answers. They do not measure performance on new phrasing or
real users. The adapter does not prove that a matching phrase refers to
the intended attribute. Evaluate separately on unseen ambiguous requests.

[Recorded questions and effects](results/literal_evidence.json)

~~~sh
python bench/literal_evidence.py
python -m pytest -q tests/test_literal_evidence.py bench/tests/test_literal_evidence_archive.py
~~~
