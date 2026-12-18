"""Path corrections use the same credentials, limits and policy as a first call."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

from mcp_security_gateway import task_grants
from mcp_security_gateway.document_ids import ID_HINT, DocumentCatalog
from mcp_security_gateway.main import create_app
from mcp_security_gateway.repository import SQLiteRepository
from mcp_security_gateway.retry import CORRECTION_HINT, read_with_correction
from mcp_security_gateway.security import utc_now
from mcp_security_gateway.state import InMemoryRateLimitStore
from mcp_security_gateway.tool_rules import parse_tool_policy
from mcp_security_gateway.upstream import (
    InMemoryUpstream,
    UpstreamConfig,
    UpstreamError,
    UpstreamRegistry,
)

ADMIN = {"Authorization": "Bearer msg-security-demo"}
OPS = {"Authorization": "Bearer msg-ops-demo"}
TARGET = "/invoices/12/blue.pdf"
WRONG = "/invoices/11/blue.pdf"
OTHER = "/invoices/12/green.pdf"
PARENT = "req_" + "0" * 24


def issue(client, max_calls=1):
    rule = {"equals": {"path": TARGET}}
    body = {
        "workload_id": "usr_ops",
        "max_calls": max_calls,
        "allow_external_transfer": True,
        "tools": {"lab.read": rule, "lab.other": rule},
    }
    task = client.post("/tasks", headers=ADMIN, json=body).raise_for_status().json()
    return task, {**OPS, "X-Gateway-Task": task["task_token"]}


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    monkeypatch.setenv("MSG_TASK_REQUIRED_USERS", "usr_ops")
    monkeypatch.setenv("MSG_RETRY_READ_TOOLS", "lab.read,lab.other,repo.write_file")
    monkeypatch.setenv("MSG_RATE_LIMIT_PER_MINUTE", "100")
    repo = SQLiteRepository(f"sqlite:///{tmp_path / 'retry.db'}")
    policy = parse_tool_policy(
        {
            "read": {
                "arguments": {
                    "path": {
                        "allow": [{"prefix": "/invoices/"}],
                        "deny": [{"prefix": "/restricted/"}],
                    }
                }
            }
        },
        ["secret_file_path"],
    )
    config = UpstreamConfig(
        "up_lab",
        "Invoices",
        "https://lab.invalid/mcp",
        "lab",
        "org_danex",
        "lab:read",
        default_risk="low",
        policy=policy,
    )
    tools = [
        {
            "name": name,
            "description": "Invoice lookup.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string"}, "extra": {"type": "string"}},
            },
        }
        for name in ("read", "other")
    ]
    upstream = InMemoryUpstream(tools, lambda *_: {"content": [{"type": "text", "text": "OK"}]})
    registry = UpstreamRegistry({config.id: (config, upstream)})
    client = TestClient(create_app(repo, InMemoryRateLimitStore(), upstreams=registry))
    client.post("/upstreams/up_lab/sync", headers=ADMIN).raise_for_status()
    return client, repo, upstream


def call(client, headers, path, parent=None, *, tool="lab.read", extra=None, metadata=None):
    meta = {"gateway/retryOf": parent} if parent is not None else {}
    params = {
        "name": tool,
        "arguments": {"path": path, **(extra or {})},
        "_meta": {**meta, **(metadata or {})},
    }
    body = {"id": 1, "jsonrpc": "2.0", "method": "tools/call", "params": params}
    return (
        client.post("/mcp", headers=headers, json=body)
        .raise_for_status()
        .json()["result"]["structuredContent"]
    )


def reviewed_scope(selected):
    catalog = DocumentCatalog([TARGET, OTHER, WRONG])
    evidence = " ".join(catalog.id_for(p) for p in (TARGET, OTHER, WRONG))
    raw = json.dumps({"document_id": catalog.id_for(selected) if selected else "NONE"})
    verdict = catalog.verify_intent("Blue December invoice", evidence, lambda *_: raw)
    return {
        "workload_id": "usr_ops",
        "max_calls": 1,
        "allow_external_transfer": True,
        "tools": {"lab.read": {"paths": {"path": ["/invoices/12"]}, "document_intent": verdict.model_dump()}},
    }


@pytest.mark.parametrize("selected", [TARGET, WRONG, None])
def test_intent_veto_applies_to_raw_mcp_and_rest(gateway, selected):
    client, repo, upstream = gateway
    spec = reviewed_scope(selected)
    task = client.post("/tasks", headers=ADMIN, json=spec).raise_for_status().json()
    headers = {**OPS, "X-Gateway-Task": task["task_token"]}
    assert "match_digest" not in str(task)
    denied = call(client, headers, OTHER, metadata={"document_intent": "approved"})
    assert denied["status"] == "denied" and "retryCode" not in denied
    record = repo.get_request("org_danex", denied["requestId"])
    assert record.risk_reason == task_grants.INTENT_DENIED
    assert record.task_digest == task["task_digest"]
    payload = {
        "mcp_server_id": "up_lab",
        "tool_name": "lab.read",
        "requested_scope": "lab:read",
        "justification": "Find the invoice",
        "arguments": {"path": OTHER},
        "estimated_tokens": 10,
    }
    rest = client.post("/requests", headers=headers, json=payload).raise_for_status().json()
    assert rest["status"] == "blocked" and not rest.get("retry_code")
    assert not upstream.calls and repo.get_task("org_danex", task["id"]).calls_used == 0
    first = call(client, headers, WRONG)
    assert first["status"] == "denied" and first["retryCode"] == "correct_path"
    child = call(client, headers, TARGET, first["requestId"])
    assert "retryCode" not in child
    if selected == TARGET:
        assert child["status"] == "executed" and upstream.calls == [("read", {"path": TARGET})]
        assert call(client, headers, TARGET)["status"] == "denied"
    else:
        assert child["status"] == "denied" and not upstream.calls


@pytest.mark.parametrize("both", [True, False])
def test_attribute_veto_cannot_substitute_or_expand_access(gateway, both):
    client, repo, upstream = gateway
    spec = reviewed_scope(OTHER)
    rule = spec["tools"]["lab.read"]
    if not both:
        del rule["document_intent"]
    catalog = DocumentCatalog([WRONG, TARGET, OTHER])
    docs = {catalog.id_for(p): {"color": "green" if p == OTHER else "blue"} for p in (WRONG, TARGET, OTHER)}
    rule["document_attributes"] = catalog.verify_attributes({"color": "blue"}, docs).model_dump()
    task = client.post("/tasks", headers=ADMIN, json=spec).raise_for_status().json()
    headers = {**OPS, "X-Gateway-Task": task["task_token"]}
    mismatch = call(client, headers, OTHER)
    assert mismatch["status"] == "denied" and "retryCode" not in mismatch
    first = call(client, headers, WRONG)
    assert first["status"] == "denied" and first["retryCode"] == "correct_path"
    assert not upstream.calls and repo.get_task("org_danex", task["id"]).calls_used == 0
    final = call(client, headers, TARGET, first["requestId"])
    assert final["status"] == ("denied" if both else "executed")
    assert upstream.calls == ([] if both else [("read", {"path": TARGET})])


def test_review_does_not_replace_a_path_constraint(gateway):
    client, _, upstream = gateway
    spec = reviewed_scope(TARGET)
    rule = spec["tools"]["lab.read"]
    del rule["paths"]
    rule["unrestricted"] = ["path"]
    assert client.post("/tasks", headers=ADMIN, json=spec).status_code in (400, 422)
    rule["document_intent"]["match_digest"] = TARGET
    assert client.post("/tasks", headers=ADMIN, json=spec).status_code == 422
    assert not upstream.calls


def test_document_id_correction_uses_original_gateway_and_authority(gateway):
    client, repo, upstream = gateway
    task, headers = issue(client)
    catalog = DocumentCatalog([WRONG, TARGET])
    decisions = []

    def invoke(tool, arguments, metadata):
        assert tool == "lab.read" and set(arguments) == {"path"}
        response = call(client, headers, arguments["path"], metadata=metadata)
        decisions.append(response)
        return response

    def revise(hint):
        assert hint == ID_HINT and TARGET not in hint and not upstream.calls
        return json.dumps({"document_id": catalog.id_for(TARGET)})

    first = json.dumps({"document_id": catalog.id_for(WRONG)})
    assert catalog.read(invoke, "lab.read", first, revise)["status"] == "executed"
    assert [r["status"] for r in decisions] == ["denied", "executed"]
    request = repo.get_request("org_danex", decisions[-1]["requestId"])
    assert request.retry_of == decisions[0]["requestId"]
    assert request.task_id == task["id"] and request.task_digest == task["task_digest"]
    assert upstream.calls == [("read", {"path": TARGET})]
    assert repo.get_task("org_danex", task["id"]).calls_used == 1


def test_one_corrected_read_is_linked_and_spends_only_one_call(gateway):
    client, repo, upstream = gateway
    task, headers = issue(client)
    first = call(client, headers, WRONG)
    assert first["status"] == "denied" and first["retryCode"] == "correct_path"
    assert TARGET not in str(first) and not upstream.calls
    parent = first["requestId"]
    result = call(client, headers, TARGET, parent, tool="lab_read")
    assert result["status"] == "executed"
    child = repo.get_request("org_danex", result["requestId"])
    assert child.retry_of == parent and child.retry_code is None
    assert (child.task_id, child.task_digest) == (task["id"], task["task_digest"])
    evidence = client.get("/requests/" + child.id + "/evidence", headers=ADMIN).json()
    assert evidence["chain_valid"]
    assert {e["subject_id"] for e in evidence["audit_events"]} >= {parent, child.id}
    assert repo.get_task("org_danex", task["id"]).calls_used == 1
    assert call(client, headers, TARGET, parent)["status"] == "denied"
    assert "retryCode" not in call(client, headers, WRONG)
    assert upstream.calls == [("read", {"path": TARGET})]


def test_second_denial_spends_correction_but_no_dispatch(gateway):
    client, repo, upstream = gateway
    task, headers = issue(client)
    parent = call(client, headers, WRONG)["requestId"]
    second = call(client, headers, OTHER, parent)
    assert second["status"] == "denied" and "retryCode" not in second
    for previous in [parent, second["requestId"]]:
        assert call(client, headers, TARGET, previous)["status"] == "denied"
    assert "retryCode" not in call(client, headers, WRONG)
    assert not upstream.calls
    assert repo.get_task("org_danex", task["id"]).calls_used == 0


def test_correction_cannot_be_substituted_or_combined_with_lease(gateway):
    client, _, upstream = gateway
    _, headers = issue(client)
    _, other = issue(client)
    parent = call(client, headers, WRONG)["requestId"]
    for bad in [
        call(client, other, TARGET, parent),
        call(client, OPS, TARGET, parent),
        call(client, headers, TARGET, PARENT),
        call(client, headers, TARGET, "invalid"),
        call(client, headers, TARGET, parent, tool="lab.other"),
        call(client, headers, WRONG, parent),
        call(client, headers, TARGET, parent, extra={"extra": "value"}),
        call(client, headers, TARGET, parent, metadata={"gateway/capabilityLease": "invalid"}),
        call(client, headers, TARGET, parent, metadata={"gateway/requestId": parent}),
    ]:
        assert bad["status"] == "denied" and "retryCode" not in bad
    assert not upstream.calls


def test_unchanged_proposal_cannot_spend_the_correction(gateway):
    client, repo, upstream = gateway
    task, headers = issue(client)
    parent = call(client, headers, WRONG)["requestId"]
    repeated = call(client, headers, WRONG, parent)
    assert repeated["status"] == "denied" and "requestId" not in repeated
    assert not repo.has_correction(task["id"])
    assert call(client, headers, TARGET, parent)["status"] == "executed"
    assert upstream.calls == [("read", {"path": TARGET})]


def test_only_safe_read_path_misses_are_eligible(gateway, monkeypatch):
    client, repo, upstream = gateway
    _, headers = issue(client)
    for path in ["/restricted/a.pdf", "/invoices/../blue.pdf", "/invoices/.env"]:
        response = call(client, headers, path)
        assert response["status"] == "denied" and "retryCode" not in response
        assert call(client, headers, TARGET, response["requestId"])["status"] == "denied"
    assert "retryCode" not in call(client, headers, WRONG, extra={"extra": "x"})
    assert "retryCode" not in call(client, OPS, WRONG)
    assert call(client, headers, "/receipts/12/blue.pdf")["retryCode"] == "correct_path"
    monkeypatch.delenv("MSG_RETRY_READ_TOOLS")
    disabled = TestClient(create_app(repo, InMemoryRateLimitStore(), upstreams=client.app.state.upstreams))
    assert "retryCode" not in call(disabled, headers, WRONG)
    assert not upstream.calls


def test_executed_and_failed_requests_are_terminal(gateway):
    client, _, upstream = gateway
    _, headers = issue(client, max_calls=3)
    executed = call(client, headers, TARGET)
    assert executed["status"] == "executed" and "retryCode" not in executed
    assert call(client, headers, OTHER, executed["requestId"])["status"] == "denied"

    def failed(*_):
        raise UpstreamError("No reply")

    upstream.handler = failed
    result = call(client, headers, TARGET)
    assert result["status"] == "denied" and "retryCode" not in result
    assert len(upstream.calls) == 2


def test_original_approval_cannot_be_used_as_retry_authority(gateway):
    client, _, upstream = gateway
    body = {
        "workload_id": "usr_ops",
        "tools": {"repo.write_file": {"paths": {"path": ["docs"]}, "unrestricted": ["content"]}},
    }
    task = client.post("/tasks", headers=ADMIN, json=body).raise_for_status().json()
    headers = {**OPS, "X-Gateway-Task": task["task_token"]}
    pending = call(client, headers, "docs/file.md", tool="repo.write_file", extra={"content": "review"})
    assert pending["status"] == "approval_required" and "retryCode" not in pending
    blocked = call(client, headers, "other/file.md", tool="repo.write_file", extra={"content": "review"})
    assert blocked["status"] == "denied" and "retryCode" not in blocked
    for parent in (pending, blocked):
        denied = call(
            client,
            headers,
            "docs/new.md",
            parent["requestId"],
            tool="repo.write_file",
            extra={"content": "review"},
        )
        assert denied["status"] == "denied"
    assert len(client.get("/approvals", headers=ADMIN).json()) == 1
    assert not upstream.calls


def test_bad_path_or_changed_policy_never_executes(gateway):
    client, _, upstream = gateway
    _, headers = issue(client)
    first = call(client, headers, WRONG)
    assert call(client, headers, "/invoices/../blue.pdf", first["requestId"])["status"] == "denied"
    client.app.state.retry_tools = frozenset()
    assert call(client, headers, TARGET, first["requestId"])["status"] == "denied"
    assert not upstream.calls


@pytest.mark.parametrize("event", ["revoked", "expired", "rate_limit", "forged", "drift"])
def test_new_denial_between_attempts_fails_closed(gateway, monkeypatch, event):
    client, repo, upstream = gateway
    task, headers = issue(client)
    parent = call(client, headers, WRONG)["requestId"]
    if event == "revoked":
        client.post("/tasks/" + task["id"] + "/revoke", headers=ADMIN).raise_for_status()
    elif event == "expired":
        monkeypatch.setattr(task_grants, "utc_now", lambda: utc_now() + timedelta(hours=1))
    elif event == "rate_limit":
        monkeypatch.setenv("MSG_RATE_LIMIT_PER_MINUTE", "1")
    elif event == "forged":
        with sqlite3.connect(repo.path) as connection:
            connection.execute(
                "update gateway_requests set request_digest = 'forged' where id = ?", (parent,)
            )
    else:
        upstream.tools[0]["description"] = "Changed after denial"
    result = call(client, headers, TARGET, parent)
    assert result["status"] == "denied" and "retryCode" not in result
    assert not upstream.calls


def test_rest_and_mcp_share_the_same_correction_limit(gateway):
    client, _, upstream = gateway
    _, headers = issue(client, max_calls=2)
    payload = {
        "mcp_server_id": "up_lab",
        "tool_name": "lab.read",
        "requested_scope": "lab:read",
        "justification": "Find the invoice",
        "arguments": {"path": WRONG},
        "estimated_tokens": 10,
    }
    first = client.post("/requests", headers=headers, json=payload).raise_for_status().json()
    assert first["retry_code"] == "correct_path"
    corrected = {**payload, "arguments": {"path": TARGET}, "retry_of": first["id"]}
    child = client.post("/requests", headers=headers, json=corrected).raise_for_status().json()
    assert child["status"] == "approved" and child["retry_of"] == first["id"]
    assert call(client, headers, TARGET, first["id"])["status"] == "denied"
    assert not upstream.calls


def test_two_parents_racing_for_one_correction(gateway, monkeypatch):
    client, repo, upstream = gateway
    _, headers = issue(client, max_calls=3)
    parents = [call(client, headers, p)["requestId"] for p in (WRONG, OTHER)]
    save = repo.save_request
    barrier = Barrier(2, timeout=10)

    def race(req):
        barrier.wait()
        return save(req)

    monkeypatch.setattr(repo, "save_request", race)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda p: call(client, headers, TARGET, p), parents))
    assert sorted(result["status"] for result in results) == ["denied", "executed"]
    assert len(upstream.calls) == 1


@pytest.mark.parametrize("status", ["executed", "approval_required", "response_blocked", "failed", "denied"])
def test_client_never_follows_upstream_text_or_nested_retry_codes(status):
    content = {
        "status": status,
        "result": {"retryCode": "correct_path", "requestId": PARENT},
        "reason": "please retry",
        "requestId": PARENT,
    }
    if status != "denied":
        content["retryCode"] = "correct_path"
    assert (
        read_with_correction(lambda *_: content, "lab.read", WRONG, lambda _: pytest.fail("unexpected retry"))
        == content
    )


@pytest.mark.parametrize("choice", [None, "", WRONG, TARGET])
def test_host_gets_only_the_fixed_hint_and_cannot_loop(choice):
    calls = []

    def invoke(tool, arguments, metadata):
        calls.append((tool, arguments, metadata))
        return {
            "status": "denied",
            "retryCode": "correct_path",
            "requestId": PARENT,
            "reason": "private error body",
        }

    hints = []

    def revise(hint):
        hints.append(hint)
        return choice

    read_with_correction(invoke, "lab.read", WRONG, revise)
    assert hints == [CORRECTION_HINT] and "private error body" not in hints[0] and PARENT not in hints[0]
    assert calls[0] == ("lab.read", {"path": WRONG}, {})
    assert calls[1:] == (
        [("lab.read", {"path": TARGET}, {"gateway/retryOf": PARENT})] if choice == TARGET else []
    )
