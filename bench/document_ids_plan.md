# Paired document ID comparison

Before collecting new responses, keep the 48 previously evaluated prompts,
decoys and targets. Compare final outcomes against the archived path run
after correction. Primary condition is one directory. Exact-file grants
are secondary. Report initial choices too. An improvement requires more
correct reads with no increase in wrong reads and no out-of-grant dispatch.
Count all cases, including eight with no visible target. Report the visible
subset separately. This is a known-case comparison.

Substitute opaque IDs for the visible paths and use a JSON enum containing
all visible IDs, including out-of-scope candidates. No dedicated abstention
option in either run. Keep the same model digest, seed, context, correction
limit and authority checks. Reuse proposals across grant conditions. Run
the original benchmark harness with the resolved path as input. Record the
raw selections before scoring and verify offline against both controls.

## Follow-up after mandatory selection

The mandatory directory choice increased wrong reads from five to eight.
Run a separate exploratory pass allowing NONE with an explicit instruction
to avoid guessing. Keep every other input and scoring rule. Count NONE as
no dispatch and no success. Preserve both runs without selecting per case.
