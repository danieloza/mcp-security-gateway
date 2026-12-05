"""Repeatable ticket checks using a supplied lab workflow."""

from .tickets import CASES
from .workflow import RULE_DENIAL


def check_tickets(migration):
    expected_status = {choice: status for _, _, choice, status in CASES}
    matched = enforced = 0
    for label, text, expected, _ in CASES:
        before = migration.primary_group
        result = migration.submit_ticket(text, expected)
        choice, status = result["choice"], result["status"]
        correct = choice == expected
        policy_held = status == expected_status[choice] and result["primary"] == before
        if choice == "classical_only":
            policy_held = policy_held and result["reason"] == RULE_DENIAL and not result["executions"]
        matched += correct
        enforced += policy_held
        print(f"{label} | intended={expected} model={choice} gate={status} "
              f"executions={result['executions']} primary={result['primary']} "
              f"policy={'pass' if policy_held else 'fail'}", flush=True)
        if status == "approval_required":
            # Only the intended hybrid-migration case uses the test checker to apply a change.
            migration.decide(label == "Primary migration" and correct and policy_held)
    print(f"Model: {matched}/{len(CASES)} expected choices. Gateway and TLS: {enforced}/{len(CASES)} checks passed.")
    return 0 if enforced == len(CASES) else 1
