"""Serve the TLS migration lab and its checker controls on loopback."""

import argparse
import os
import secrets
import subprocess
import sys
from contextlib import asynccontextmanager, nullcontext
from pathlib import Path
from threading import Lock
from typing import Annotated
from urllib.parse import urlsplit

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, StringConstraints
from starlette.middleware.trustedhost import TrustedHostMiddleware

# Keep the direct script command available as well as python -m.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from examples.tls_migration.agent import SCRIPTED, local_model
from examples.tls_migration.checks import check_tickets
from examples.tls_migration.gateway_adapter import local_gateway
from examples.tls_migration.monitor import monitor_loop
from examples.tls_migration.review import mount_review
from examples.tls_migration.tickets import CASES
from examples.tls_migration.workflow import TICKET_PHASES, Migration

HERE = Path(__file__).resolve().parent
PROJECTS = HERE.parents[2]
LAB_FAILURES = (RuntimeError, ValueError, OSError, httpx.HTTPError, subprocess.SubprocessError)


class TicketInput(BaseModel):
    text: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


def panel(migration, origin, reviewer_origin, checker_code, *, monitor_interval=None, drift_demo=False):
    lock = Lock()

    @asynccontextmanager
    async def lifespan(_app):
        monitoring = (monitor_loop(migration.monitor_primary, lock, monitor_interval)
                      if monitor_interval is not None else nullcontext())
        with monitoring:
            yield

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    operator_host = urlsplit(origin).netloc
    mount_review(app, migration, lock, reviewer_origin, checker_code, LAB_FAILURES, drift_demo=drift_demo)
    actions = {
        "prepare": ({"ready"}, migration.prepare),
        "compatibility": ({"migrated"}, migration.check_downgrade),
        "reset": ({"complete", "declined", "inconclusive", "ticket_ready", "error", "drift_demo"}, migration.reset),
    }

    def require_operator_host(request):
        if request.headers.get("host") != operator_host:
            raise HTTPException(403, "Use the operator address to submit lab requests.")

    def run_action(request, phases, run):
        require_operator_host(request)
        if request.headers.get("origin") != origin:
            raise HTTPException(403, "Use the local panel to change the lab state.")
        with lock:
            if migration.state["phase"] not in phases:
                raise HTTPException(409, "This action is unavailable in the current phase.")
            try:
                run()
            except LAB_FAILURES as exc:
                migration.event("Lab stopped", str(exc), "blocked")
                migration.state["phase"] = "error"
        return {"ok": True}

    @app.get("/")
    def index(request: Request):
        require_operator_host(request)
        return FileResponse(HERE / "panel.html", headers={"Cache-Control": "no-store"})

    @app.get("/api/state")
    def state(request: Request):
        require_operator_host(request)
        with lock:
            return dict(migration.state, reviewer_url=reviewer_origin + "/review", events=list(migration.state["events"]),
                        measurements=dict(migration.state["measurements"]))

    @app.get("/api/tickets/examples")
    def examples(request: Request):
        require_operator_host(request)
        return [{"label": label, "text": text} for label, text, _, _ in CASES]

    @app.post("/api/tickets")
    def submit(request: Request, ticket: TicketInput):
        if not migration.agent.supports_free_text:
            raise HTTPException(409, "Free-text tickets need the local model.")
        return run_action(request, TICKET_PHASES, lambda: migration.submit_ticket(ticket.text))

    @app.post("/api/actions/{action}")
    def act(action: str, request: Request):
        require_operator_host(request)
        if action in ("approve", "decline"):
            raise HTTPException(403, "Only the checker can decide a pending request.")
        if action not in actions:
            raise HTTPException(404, "Unknown lab action.")
        phases, run = actions[action]
        return run_action(request, phases, run)

    return app


def write_checker_code(path: Path, code: str) -> None:
    """Write the checker sign-in code to a new file that only its owner can read.

    The mode is set when the file is created, so the code is never readable by
    others, not even briefly. On Windows the file inherits the folder's ACL.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as output:
        output.write(code + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--scripted", action="store_true", help="use repeatable scripted choices")
    parser.add_argument("--check-tickets", action="store_true", help="run the fixed ticket set on a fresh lab and exit")
    parser.add_argument("--checker-code-file", type=Path, help="write the checker sign-in code to a new local file")
    parser.add_argument("--drift-demo", action="store_true", help="enable the checker-only fixture change for the drift demo")
    parser.add_argument("--no-monitor", action="store_true", help="run the migration and review without background TLS probes")
    parser.add_argument("--model-python", type=Path,
                        default=PROJECTS / "danex-rag-service/.venv/Scripts/python.exe")
    cache = Path.home() / ".cache/huggingface/hub/models--google--flan-t5-small"
    ref = cache / "refs/main"
    parser.add_argument("--model-dir", type=Path,
                        default=cache / "snapshots" / ref.read_text().strip() if ref.is_file() else None)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.no_monitor and args.drift_demo:
        parser.error("--drift-demo needs the monitor")
    use_model = not args.scripted
    if use_model and (not args.model_python.is_file() or not args.model_dir
                      or not (args.model_dir / "model.safetensors").is_file()):
        parser.error("Provide a Python environment with torch and transformers and cached FLAN-T5 weights, or select --scripted.")
    model = local_model(args.model_python, args.model_dir) if use_model else nullcontext(SCRIPTED)
    origin = f"http://127.0.0.1:{args.port}"
    reviewer_origin = f"http://localhost:{args.port}"
    interval = None if args.no_monitor else 4
    with model as agent, local_gateway() as (gateway, transport):
        migration = Migration(gateway, transport, agent, monitor_enabled=interval is not None)
        if args.check_tickets:
            return check_tickets(migration)
        checker_code = secrets.token_urlsafe(24)
        print(f"Operator {origin}/\nChecker {reviewer_origin}/review", flush=True)
        if args.checker_code_file:
            write_checker_code(args.checker_code_file, checker_code)
            print(f"Checker code file: {args.checker_code_file}", flush=True)
        else:
            print(f"Checker sign-in code: {checker_code}", flush=True)
        uvicorn.run(panel(migration, origin, reviewer_origin, checker_code, monitor_interval=interval,
                          drift_demo=args.drift_demo), host="127.0.0.1",
                    port=args.port, access_log=False, proxy_headers=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
