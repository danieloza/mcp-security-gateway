# Blind document review on the reused ID set

Primary comparison is the archived optional-ID agent (NONE allowed) with a
directory grant, after the existing correction. Also report forced IDs and
both exact-file controls. Keep every original choice and correction fixed.
Use all 48 prior requests with the original visible descriptions and IDs.
This is a paired development experiment, no longer a fresh holdout.

Collect one independent choice per request with the same local Qwen model,
seed 17, temperature zero, thinking off, schema with NONE. No proposed ID,
grant, case label, target or correction history in the review prompt.
Reuse that verdict for both agents, both grants and any correction.
Do not tune or resample. Disagreement or abstention vetoes the read.

Count wrong reads prevented, correct reads lost, remaining wrong and correct
reads and no dispatch. Require each dispatch to be identical to its original
or absent, with no change to the original scope or one-call budget. Report
the trade-off even if a reduction comes at the expense of correct reads.
