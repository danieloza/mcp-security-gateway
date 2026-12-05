"""Loopback checker session and exact-request decisions for the TLS lab."""

import secrets
from pathlib import Path
from time import monotonic
from typing import Literal
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

SESSION_COOKIE = "tls_lab_checker"
SESSION_SECONDS = 3600
PENDING_PHASES = {"pending", "ticket_pending"}


class SignIn(BaseModel):
    code: str = Field(min_length=1, max_length=128)


class ReviewDecision(BaseModel):
    request_id: str = Field(min_length=1, max_length=128)
    digest: str = Field(min_length=64, max_length=64)
    decision: Literal["approved", "denied"]


def mount_review(app, migration, lock, reviewer_origin, code, failure_types, *, drift_demo=False):
    reviewer_host = urlsplit(reviewer_origin).netloc
    session = ""
    expires = 0.0

    def require_reviewer_host(request: Request):
        if request.headers.get("host") != reviewer_host:
            raise HTTPException(403, "Use the checker address to review requests.")

    def require_origin(request: Request):
        require_reviewer_host(request)
        if request.headers.get("origin") != reviewer_origin:
            raise HTTPException(403, "Use the checker page to submit a decision.")

    def require_session(request: Request):
        supplied = request.cookies.get(SESSION_COOKIE, "")
        if monotonic() >= expires or not secrets.compare_digest(supplied.encode(), session.encode()):
            raise HTTPException(401, "Sign in as the checker.")

    @app.get("/review")
    def page(request: Request):
        require_reviewer_host(request)
        return FileResponse(Path(__file__).with_name("review.html"), headers={"Cache-Control": "no-store"})

    @app.post("/review/session")
    def sign_in(request: Request, response: Response, body: SignIn):
        nonlocal expires, session
        require_origin(request)
        if not secrets.compare_digest(body.code.strip().encode(), code.encode()):
            raise HTTPException(401, "Incorrect checker code.")
        with lock:
            session = secrets.token_urlsafe(32)
            expires = monotonic() + SESSION_SECONDS
            response.set_cookie(SESSION_COOKIE, session, max_age=SESSION_SECONDS, path="/review",
                                httponly=True, samesite="strict")
        return {"ok": True}

    @app.delete("/review/session")
    def sign_out(request: Request, response: Response):
        nonlocal expires, session
        require_origin(request)
        with lock:
            require_session(request)
            session, expires = "", 0.0
            response.delete_cookie(SESSION_COOKIE, path="/review")
        return {"ok": True}

    @app.get("/review/state")
    def state(request: Request, response: Response):
        require_reviewer_host(request)
        with lock:
            require_session(request)
            response.headers["Cache-Control"] = "no-store"
            return {
                "pending": migration.state["approval"] if migration.state["phase"] in PENDING_PHASES else None,
                "canary": migration.state["measurements"].get("canary"),
                "last_decision": migration.state["last_decision"],
                "drift_demo_available": drift_demo and migration.state["phase"] == "complete",
            }

    @app.post("/review/lab/drift")
    def simulate_drift(request: Request):
        if not drift_demo:
            raise HTTPException(404, "The fixture change is disabled.")
        require_origin(request)
        with lock:
            require_session(request)
            if migration.state["phase"] != "complete":
                raise HTTPException(409, "Complete the guided downgrade check first.")
            try:
                migration.simulate_external_change()
            except failure_types as exc:
                raise HTTPException(502, "The fixture change could not be applied.") from exc
        return {"ok": True}

    @app.post("/review/decision")
    def decide(request: Request, body: ReviewDecision):
        require_origin(request)
        with lock:
            require_session(request)
            pending = migration.state["approval"]
            if (migration.state["phase"] not in PENDING_PHASES or pending is None
                    or (body.request_id, body.digest) != (pending["request_id"], pending["digest"])):
                raise HTTPException(409, "That request is no longer pending. Review the current request.")
            try:
                migration.decide(body.decision == "approved")
            except failure_types as exc:
                migration.event("Lab stopped", str(exc), "blocked")
                migration.state["phase"] = "error"
                raise HTTPException(502, "The lab stopped while processing the decision. Check the operator evidence.") from exc
            return {"ok": True}
