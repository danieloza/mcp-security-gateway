"""Verify the approved posture using an independent TLS probe."""

import subprocess
from contextlib import contextmanager
from datetime import datetime, timezone
from threading import Event, Thread


def observe_tls(probe, expected, approval_digest):
    try:
        observed = probe("primary")
    except (RuntimeError, OSError, subprocess.SubprocessError):
        observed = None
    status = "probe_failed" if observed is None else "matched" if observed == expected else "drift"
    return {"status": status, "expected": expected, "observed": observed,
            "approval_digest": approval_digest, "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}


@contextmanager
def monitor_loop(sample, lock, interval):
    """Run measurements under the same lock as changes to the demo listeners."""
    stopped = Event()

    def watch():
        while not stopped.wait(interval):
            with lock:
                if not stopped.is_set():
                    sample()

    monitor = Thread(target=watch, name="tls-lab-monitor")
    monitor.start()
    try:
        yield
    finally:
        stopped.set()
        monitor.join()
