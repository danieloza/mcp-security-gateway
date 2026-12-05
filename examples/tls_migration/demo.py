"""Run the governed TLS migration workflow from the terminal."""

import argparse
import sys
from pathlib import Path

# Keep the direct script command available as well as python -m.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from examples.tls_migration.agent import SCRIPTED
from examples.tls_migration.gateway_adapter import local_gateway, require
from examples.tls_migration.workflow import Migration

def report_events(migration, since):
    events = migration.state["events"]
    for entry in events[since:]:
        print(f"{entry['title']}: {entry['detail']}", flush=True)
    return len(events)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auto-approve", action="store_true", help="simulate the checker for unattended verification")
    args = parser.parse_args()
    with local_gateway() as (gateway, transport):
        migration = Migration(gateway, transport, SCRIPTED, monitor_enabled=False)
        migration.prepare()
        last = report_events(migration, 0)
        pending = migration.state["approval"]
        if args.auto_approve:
            print("Automated test checker approves the exact request.")
            approved = True
        else:
            try:
                approved = input(f"Approve primary -> hybrid, digest {pending['digest']}? Type approve: ").strip() == "approve"
            except EOFError:
                approved = False
        migration.decide(approved)
        last = report_events(migration, last)
        if not approved:
            print("Migration declined.")
            return
        migration.check_downgrade()
        report_events(migration, last)
        require(migration.state["phase"] == "complete", "Downgrade block could not be verified.")
        print("PASS: approved migration, compatible clients, blocked downgrade.")


if __name__ == "__main__":
    main()
