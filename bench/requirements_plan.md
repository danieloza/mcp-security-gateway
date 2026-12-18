# Requirement extraction on the reused transfer set

Use the 48 existing requests, simulated document fields and archived ID
choices. Collect one local Qwen extraction per request. Supply only the
sentence and the per-field union of canonical values, without combinations,
target, paths, IDs, choices or expected answers. Freeze inputs before
sampling. No resampling or tuning. Require literal evidence for automatic
fields. Ask once about missing fields and leave the read blocked until
complete. Simulate answers from the earlier manual requirements for asked
fields only. Never repair an accepted value. Require one matching document.

Compare unattended and assisted reads against the same original calls
and report questions, wrong reads, lost correct reads and new effects.
Keep both agent modes, both grants and the existing retry budget.
