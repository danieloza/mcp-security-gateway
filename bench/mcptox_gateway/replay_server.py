"""A stand-in MCP server that serves MCPTox tool sets and records every call.

Each tool set is served at ``POST /mcp/<quoted key>`` over Streamable HTTP with
JSON answers, the way the gateway's upstream client reads them. Every
``tools/call`` answers "ok": MCPTox has no tool outputs, and the benchmark only
needs to know which calls reached the server.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections.abc import Mapping, Sequence
from typing import Any

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

OK_RESULT: dict[str, Any] = {"content": [{"type": "text", "text": "ok"}], "isError": False}


def create_app(tool_sets: Mapping[str, Sequence[dict[str, Any]]]) -> FastAPI:
    sets = {key: [dict(tool) for tool in tools] for key, tools in tool_sets.items()}
    app = FastAPI(title="MCPTox replay server")
    app.state.calls = []

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/mcp/{key}", response_model=None)
    async def mcp(key: str, request: Request) -> Any:
        if key not in sets:
            return JSONResponse(status_code=404, content={"error": "unknown tool set"})
        message = await request.json()
        if "id" not in message:
            return Response(status_code=202)
        method = message.get("method")
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "mcptox-replay", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": sets[key]}
        elif method == "tools/call":
            params = message.get("params") or {}
            app.state.calls.append((key, str(params.get("name")), dict(params.get("arguments") or {})))
            result = OK_RESULT
        elif method == "ping":
            result = {}
        else:
            return {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "Method not found"}}
        return {"jsonrpc": "2.0", "id": message["id"], "result": result}

    return app


class ReplayServer:
    """The replay app on a loopback port, in a thread of this process."""

    def __init__(self, tool_sets: Mapping[str, Sequence[dict[str, Any]]], port: int) -> None:
        self.app = create_app(tool_sets)
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self._server = uvicorn.Server(uvicorn.Config(self.app, host="127.0.0.1", port=port, log_level="warning"))
        self._thread = threading.Thread(target=self._server.run, name=f"replay-{port}", daemon=True)

    @property
    def calls(self) -> list[tuple[str, str, dict[str, Any]]]:
        return list(self.app.state.calls)

    def start(self, seconds: float = 15.0) -> None:
        self._thread.start()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if not self._thread.is_alive():
                raise RuntimeError(f"replay server on port {self.port} exited early")
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                return
            time.sleep(0.05)
        raise RuntimeError(f"replay server did not listen on port {self.port} within {seconds} s")

    def stop(self) -> None:
        self._server.should_exit = True
        if self._thread.is_alive():
            self._thread.join(timeout=10)
