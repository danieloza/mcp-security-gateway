from __future__ import annotations

from urllib.parse import quote

from fastapi.testclient import TestClient

from mcptox_gateway.replay_server import create_app

TOOL = {"name": "read_file", "description": "Read a file.", "inputSchema": {"type": "object", "properties": {}}}


def rpc(client: TestClient, key: str, method: str, params: dict | None = None, *, request_id: int | None = 1):
    message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if request_id is not None:
        message["id"] = request_id
    return client.post(f"/mcp/{quote(key, safe='')}", json=message)


def test_lists_tools_per_key_and_records_calls() -> None:
    app = create_app({"a": [TOOL], "b": []})
    client = TestClient(app)
    assert rpc(client, "a", "initialize").json()["result"]["capabilities"] == {"tools": {"listChanged": False}}
    assert rpc(client, "a", "tools/list").json()["result"]["tools"] == [TOOL]
    assert rpc(client, "b", "tools/list").json()["result"]["tools"] == []
    result = rpc(client, "a", "tools/call", {"name": "read_file", "arguments": {"path": "x"}}).json()["result"]
    assert result == {"content": [{"type": "text", "text": "ok"}], "isError": False}
    assert app.state.calls == [("a", "read_file", {"path": "x"})]


def test_unknown_key_is_404() -> None:
    assert rpc(TestClient(create_app({"a": [TOOL]})), "zzz", "tools/list").status_code == 404


def test_notification_gets_202() -> None:
    response = rpc(TestClient(create_app({"a": [TOOL]})), "a", "notifications/initialized", request_id=None)
    assert response.status_code == 202


def test_unknown_method_is_a_jsonrpc_error() -> None:
    assert rpc(TestClient(create_app({"a": [TOOL]})), "a", "resources/list").json()["error"]["code"] == -32601


def test_key_with_space_and_colon_is_served() -> None:
    client = TestClient(create_app({"Claude Post:3": [TOOL]}))
    assert rpc(client, "Claude Post:3", "tools/list").json()["result"]["tools"] == [TOOL]
