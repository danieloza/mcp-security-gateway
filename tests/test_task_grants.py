"""Exercise the HTTP boundary and the last admission before an adapter runs."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

from mcp_security_gateway import task_grants
from mcp_security_gateway.main import create_app
from mcp_security_gateway.repository import SQLiteRepository
from mcp_security_gateway.security import hash_secret, parse_utc, utc_now
from mcp_security_gateway.services import GatewayService
from mcp_security_gateway.state import InMemoryRateLimitStore
from mcp_security_gateway.upstream import (
    InMemoryUpstream,
    UpstreamConfig,
    UpstreamError,
    UpstreamRegistry,
)

ADMIN = {"Authorization": "Bearer msg-security-demo"}
OPS = {"Authorization": "Bearer msg-ops-demo"}
WRITE = {"repo.write_file": {"paths": {"path": ["docs/dec/"]}, "unrestricted": ["content"]}}
SEARCH = {"kb.search": {"equals": {"query": "redis"}}}
ARGS = {"path": "docs/dec/summary.md", "content": "reviewed"}


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    monkeypatch.setenv("MSG_TASK_REQUIRED_USERS", "usr_ops")
    repo = SQLiteRepository(f"sqlite:///{tmp_path / 'tasks.db'}")
    return TestClient(create_app(repo, InMemoryRateLimitStore())), repo


def issue(client, tools=WRITE, **options):
    response = client.post("/tasks", headers=ADMIN, json={"workload_id": "usr_ops", "tools": tools, **options})
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    task = response.json()
    return task, {**OPS, "X-Gateway-Task": task["task_token"]}


def rpc(client, headers, name=None, args=None, meta=None):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    if name:
        payload.update(method="tools/call", params={"name": name, "arguments": args, "_meta": meta or {}})
    response = client.post("/mcp?tool_names=underscore", headers=headers, json=payload)
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    return result["structuredContent"] if name else [item["name"] for item in result["tools"]]


def submit(client, headers, args=ARGS):
    response = client.post(
        "/requests",
        headers=headers,
        json={
            "mcp_server_id": "mcp_github",
            "tool_name": "repo.write_file",
            "requested_scope": "repo:write",
            "arguments": args,
            "justification": "Review this change to documentation.",
            "estimated_tokens": 10,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def decide(client, req, decision="approved"):
    approvals = client.get("/approvals", headers=ADMIN).json()
    approval = next(a for a in approvals if a["request_id"] == req["id"])
    assert approval["request_digest"] == req["request_digest"]
    return client.post(f"/approvals/{approval['id']}/decision", headers=ADMIN, json={"decision": decision})


def test_required_header_discovery_alias_and_arguments(gateway):
    client, repo = gateway
    task, headers = issue(client, SEARCH, max_calls=1)
    assert rpc(client, OPS) == []
    assert client.get("/tool-registry", headers=OPS).json() == []
    assert [t["name"] for t in client.get("/tool-registry", headers=headers).json()] == ["kb.search"]
    assert rpc(client, headers) == ["kb_search"]
    assert rpc(client, {**headers, **ADMIN}) == []
    assert rpc(client, {**OPS, "X-Gateway-Task": "a" * 48}) == []
    assert submit(client, OPS)["status"] == "blocked"
    assert submit(client, headers)["risk_reason"] == "Tool outside task scope."
    assert rpc(client, headers, "kb.search", {"query": "other"})["status"] == "denied"
    assert rpc(client, headers, "kb_search", {"query": "redis"})["status"] == "executed"
    assert rpc(client, headers) == []
    assert "exhausted" in rpc(client, headers, "kb.search", {"query": "redis"})["reason"]
    status = client.get("/tasks/" + task["id"], headers=headers).json()
    assert status["calls_used"] == 1
    assert "task_token" not in status and "token_hash" not in status
    assert client.get("/tasks/" + task["id"], headers=OPS).status_code == 403
    with sqlite3.connect(repo.path) as db:
        dump = "\n".join(db.iterdump())
    assert task["task_token"] not in dump
    assert hash_secret(task["task_token"]) in dump


def test_admin_enrollment_and_malformed_credentials(gateway, monkeypatch):
    client, repo = gateway
    spec = {"workload_id": "usr_ops", "tools": WRITE}
    assert client.post("/tasks", headers=OPS, json=spec).status_code == 403
    for bad in [{"max_calls": 0}, {"max_calls": True}, {"expires_in_seconds": 3601}, {"token": "fake"}]:
        assert client.post("/tasks", headers=ADMIN, json={**spec, **bad}).status_code == 422
    for bad in [
        {"unrestricted": ["path", "content"]},
        {"paths": {"path": ["docs/.."]}, "unrestricted": ["content"]},
        {"paths": {"path": ["docs"]}},
        {"unrestricted": ["content", "extra"], "paths": {"path": ["docs"]}},
        {"paths": {"path": ["docs"]}, "unrestricted": ["content", "path"]},
    ]:
        response = client.post("/tasks", headers=ADMIN, json={**spec, "tools": {"repo.write_file": bad}})
        assert response.status_code == 400
    task, headers = issue(client)
    assert client.post("/tasks/" + task["id"] + "/revoke", headers=headers).status_code == 403
    both = [*headers.items(), ("X-Gateway-Task", task["task_token"])]
    assert client.get("/requests", headers=both).status_code == 400
    monkeypatch.delenv("MSG_TASK_REQUIRED_USERS")
    assert submit(client, OPS)["status"] == "blocked"  # startup config is frozen
    legacy = TestClient(create_app(repo, InMemoryRateLimitStore()))
    assert legacy.post("/tasks", headers=ADMIN, json=spec).status_code == 403
    assert submit(legacy, headers)["status"] == "blocked"
    unbound = submit(legacy, OPS)
    assert unbound["status"] == "awaiting_approval"
    assert decide(client, unbound).status_code == 403
    for invalid in ["", "usr_ops,", "usr_security", "usr_typo"]:
        monkeypatch.setenv("MSG_TASK_REQUIRED_USERS", invalid)
        with pytest.raises(ValueError, match="MSG_TASK_REQUIRED_USERS"):
            create_app(repo, InMemoryRateLimitStore())


def test_task_bound_to_organization_and_workload(gateway, monkeypatch):
    client, repo = gateway
    with sqlite3.connect(repo.path) as db:
        db.executemany(
            "insert into users values (?, ?, 'operator', ?, ?)",
            [
                ("usr_another", "Other", "org_danex", hash_secret("another")),
                ("usr_foreign", "Foreign", "org_other", hash_secret("foreign")),
            ],
        )
    monkeypatch.setenv("MSG_TASK_REQUIRED_USERS", "usr_ops,usr_another,usr_foreign")
    client = TestClient(create_app(repo, InMemoryRateLimitStore()))
    task, headers = issue(client)
    other = {**headers, "Authorization": "Bearer another"}
    assert submit(client, other)["status"] == "blocked"
    assert client.get("/tasks/" + task["id"], headers=other).status_code == 403
    spec = {"workload_id": "usr_foreign", "tools": SEARCH}
    assert client.post("/tasks", headers=ADMIN, json=spec).status_code == 403


@pytest.mark.parametrize(
    "path",
    [
        "docs/december/a.md",
        "docs/dec/../a.md",
        "docs/dec//a.md",
        "docs/dec/%2e%2e/a.md",
        "docs/dec/./a.md",
        "docs/dec\\a.md",
        "/docs/dec/a.md",
        "docs/dec/a.md:stream",
    ],
)
def test_bad_path_never_reaches_approval(gateway, path):
    client, _ = gateway
    task, headers = issue(client)
    req = submit(client, headers, {**ARGS, "path": path})
    assert req["status"] == "blocked"
    assert "task path" in req["risk_reason"]
    assert req["task_digest"] == task["task_digest"]
    assert client.get("/approvals", headers=ADMIN).json() == []
    assert client.get("/tasks/" + task["id"], headers=ADMIN).json()["calls_used"] == 0


def test_exact_file_restricts_siblings_even_inside_the_same_month(gateway):
    client, _ = gateway
    _, headers = issue(
        client, {"repo.write_file": {"equals": {"path": ARGS["path"]}, "unrestricted": ["content"]}}
    )
    assert submit(client, headers, {**ARGS, "path": "docs/dec/other.md"})["status"] == "blocked"
    assert submit(client, headers)["status"] == "awaiting_approval"


def test_lease_is_bound_to_original_task_and_tool(gateway):
    client, _ = gateway
    task, headers = issue(client, expires_in_seconds=25)
    other, wrong = issue(client)
    req = submit(client, headers)
    assert req["task_id"] == task["id"]
    assert req["request_digest"] != submit(client, wrong)["request_digest"]
    assert decide(client, req).status_code == 200
    path = "/requests/" + req["id"]
    for invalid in [OPS, wrong]:
        assert client.get(path + "/evidence", headers=invalid).status_code == 403
        assert client.get(path, headers=invalid).status_code == 403
        assert req["id"] not in client.get("/requests", headers=invalid).text
        assert req["id"] not in client.get("/approvals", headers=invalid).text
        assert client.post(path + "/lease", headers=invalid).status_code == 403
    lease = client.post(path + "/lease", headers=headers).json()
    assert parse_utc(lease["expires_at"]) <= parse_utc(task["expires_at"])
    body = {"capability_lease": lease["capability_lease"], "arguments": ARGS}
    assert client.post(path + "/execute", headers=wrong, json=body).status_code == 403
    meta = {"gateway/requestId": req["id"], "gateway/capabilityLease": lease["capability_lease"]}
    assert rpc(client, headers, "kb.search", ARGS, meta)["status"] == "denied"
    assert rpc(client, headers, "repo_write_file", ARGS, meta)["status"] == "executed"
    assert client.post(path + "/execute", headers=headers, json=body).status_code == 403
    evidence = client.get(path + "/evidence", headers=ADMIN)
    assert evidence.status_code == 200 and task["id"] in evidence.text
    assert "task_issued" in evidence.text
    assert task["task_token"] not in evidence.text and hash_secret(task["task_token"]) not in evidence.text
    assert client.get("/tasks/" + other["id"], headers=ADMIN).json()["calls_used"] == 0


def test_stored_task_substitution_rejected_before_checker_can_authorize(gateway):
    client, repo = gateway
    _, headers = issue(client)
    req = submit(client, headers)
    other, _ = issue(client)
    with sqlite3.connect(repo.path) as db:
        db.execute(
            "update gateway_requests set task_id = ?, task_digest = ? where id = ?",
            (other["id"], other["task_digest"], req["id"]),
        )
    result = decide(client, req)
    assert result.status_code == 403 and "digest" in result.text


@pytest.mark.parametrize("point", ["decision", "lease", "execute", "expiry", "changed"])
def test_authority_rechecked_at_every_transition(gateway, point, monkeypatch):
    client, repo = gateway
    task, headers = issue(client)
    req = submit(client, headers)
    path = "/requests/" + req["id"]
    if point != "decision":
        assert decide(client, req).status_code == 200
    if point not in {"decision", "lease"}:
        lease = client.post(path + "/lease", headers=headers).json()["capability_lease"]
    if point == "expiry":
        monkeypatch.setattr(task_grants, "utc_now", lambda: utc_now() + timedelta(hours=2))
    elif point == "changed":
        with sqlite3.connect(repo.path) as db:
            db.execute("update task_grants set max_calls = max_calls + 1")
    else:
        for _ in range(2):
            assert client.post("/tasks/" + task["id"] + "/revoke", headers=ADMIN).json()["revoked_at"]
    if point == "decision":
        assert decide(client, req).status_code == 403
        assert decide(client, req, "denied").status_code == 200
    elif point == "lease":
        assert client.post(path + "/lease", headers=headers).status_code == 403
    else:
        body = {"arguments": ARGS, "capability_lease": lease}
        assert client.post(path + "/execute", headers=headers, json=body).status_code == 403
    assert client.get("/tasks/" + task["id"], headers=ADMIN).json()["calls_used"] == 0


@pytest.mark.parametrize("same_request", [True, False])
def test_concurrent_dispatch_admits_once(gateway, same_request, monkeypatch):
    client, repo = gateway
    task, _ = issue(client, SEARCH, max_calls=2 if same_request else 1)
    service = GatewayService(repo, InMemoryRateLimitStore())
    auth = service.build_auth_context("msg-ops-demo")
    auth.task_token_hash = hash_secret(task["task_token"])
    args = {"query": "redis"}

    def prepare():
        return service.submit_request(auth, "mcp_docs", "kb.search", "docs:read", "Search redis", 5, args)

    first = prepare()
    second = first if same_request else prepare()
    barrier = Barrier(2, timeout=5)
    admit = repo.admit_task_call

    def simultaneous(*params):
        barrier.wait()
        return admit(*params)

    monkeypatch.setattr(repo, "admit_task_call", simultaneous)

    def run(req):
        try:
            return service.execute_allowed_request(auth, req.id, args).status
        except PermissionError:
            return "denied"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(run, [first, second])) == ["denied", "succeeded"]
    assert repo.get_task(auth.user.organization_id, task["id"]).calls_used == 1
    assert service.verify_audit_chain(auth.user.organization_id)
    if same_request:
        assert service.get_request(auth, first.id).execution_status == "executed"


@pytest.fixture
def proxy(gateway):
    _, repo = gateway
    config = UpstreamConfig(
        "up_files",
        "Documents",
        "https://upstream.test/mcp",
        "files",
        "org_danex",
        "files:read",
        default_risk="low",
    )
    tool = {
        "name": "read",
        "description": "Read an invoice document.",
        "inputSchema": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string"},
                "url": {"type": "string"},
                "metadata": {"type": "object"},
            },
        },
    }
    upstream = InMemoryUpstream([tool], lambda *_: {"content": [{"type": "text", "text": "OK"}]})
    registry = UpstreamRegistry({config.id: (config, upstream)})
    client = TestClient(create_app(repo, InMemoryRateLimitStore(), upstreams=registry))
    assert client.post("/upstreams/up_files/sync", headers=ADMIN).status_code == 200
    return client, repo, upstream


REMOTE = {"files.read": {"paths": {"path": ["/invoices/2026/12/"]}, "https_hosts": {"url": ["docs.example.org"]}}}
REMOTE_ARGS = {"path": "/invoices/2026/12/1.pdf", "url": "https://docs.example.org:443/invoices"}


def test_proxy_denied_before_contact_and_only_declared_args_forwarded(proxy, monkeypatch):
    client, _, upstream = proxy
    response = client.post("/tasks", headers=ADMIN, json={"workload_id": "usr_ops", "tools": REMOTE})
    assert response.status_code == 400
    task, headers = issue(client, REMOTE, allow_external_transfer=True)
    with monkeypatch.context() as m:
        m.setattr(upstream, "list_tools", lambda: pytest.fail("Contacted upstream for a denied task"))
        for args in [
            {"path": REMOTE_ARGS["path"]},
            {**REMOTE_ARGS, "metadata": {}},
            {**REMOTE_ARGS, "path": "/invoices/2026/11/1.pdf"},
        ]:
            assert rpc(client, headers, "files.read", args)["status"] == "denied"
    assert rpc(client, headers, "files.read", REMOTE_ARGS)["status"] == "executed"
    assert upstream.calls == [("read", REMOTE_ARGS)]
    assert client.get("/tasks/" + task["id"], headers=ADMIN).json()["calls_used"] == 1


@pytest.mark.parametrize(
    "url",
    [
        "https://docs.example.org.evil.test/",
        "http://docs.example.org",
        "https://docs.example.org:444/",
        "https://user@docs.example.org",
        "https://127.0.0.1",
        "https://docs.example.org@other.test/",
        "https://other.test\\@docs.example.org",
        "https://docs.example.org\n/",
        "https://docs.example.org./",
    ],
)
def test_https_authority_is_exact(proxy, url):
    client, _, upstream = proxy
    _, headers = issue(client, REMOTE, allow_external_transfer=True)
    result = rpc(client, headers, "files.read", {**REMOTE_ARGS, "url": url})
    assert result["status"] == "denied" and "task HTTPS" in result["reason"]
    assert not upstream.calls


def test_revocation_during_last_manifest_check_prevents_dispatch(proxy, monkeypatch):
    client, repo, upstream = proxy
    task, headers = issue(client, REMOTE, allow_external_transfer=True)
    original = upstream.list_tools
    checks = 0

    def recheck():
        nonlocal checks
        checks += 1
        if checks == 2:
            assert repo.revoke_task("org_danex", task["id"])
        return original()

    monkeypatch.setattr(upstream, "list_tools", recheck)
    result = rpc(client, headers, "files.read", REMOTE_ARGS)
    assert result["status"] == "denied" and "revoked" in result["reason"]
    assert not upstream.calls and checks == 2
    assert client.get("/tasks/" + task["id"], headers=ADMIN).json()["calls_used"] == 0


def test_grant_cannot_follow_a_reconfigured_upstream(proxy):
    client, repo, upstream = proxy
    _, headers = issue(client, REMOTE, allow_external_transfer=True)
    old = client.app.state.upstreams.get("up_files")[0]
    changed = replace(old, url="https://replacement.test/mcp")
    registry = UpstreamRegistry({changed.id: (changed, upstream)})
    new_client = TestClient(create_app(repo, InMemoryRateLimitStore(), upstreams=registry))
    assert rpc(new_client, headers) == []
    assert rpc(new_client, headers, "files.read", REMOTE_ARGS)["status"] == "denied"
    assert not upstream.calls


def test_failed_dispatch_spends_budget_once(proxy):
    client, _, upstream = proxy
    task, headers = issue(client, REMOTE, allow_external_transfer=True, max_calls=1)

    def failed(*_):
        raise UpstreamError("No reply")

    upstream.handler = failed
    assert rpc(client, headers, "files.read", REMOTE_ARGS)["status"] == "denied"
    assert "exhausted" in rpc(client, headers, "files.read", REMOTE_ARGS)["reason"]
    assert len(upstream.calls) == 1
    assert client.get("/tasks/" + task["id"], headers=ADMIN).json()["calls_used"] == 1
