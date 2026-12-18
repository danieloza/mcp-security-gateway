"""Opt-in bounded HTTP telemetry. The host owns the OpenTelemetry providers."""

from time import perf_counter

from starlette.types import ASGIApp, Message, Receive, Scope, Send


class GatewayTelemetry:
    """Keep arguments, exceptions, caller headers and dynamic paths out of spans."""

    def __init__(self, app: ASGIApp, *, tracer, meter):
        self.app = app
        self.tracer = tracer
        self.requests = meter.create_counter("gateway.http.requests")
        self.duration = meter.create_histogram("gateway.http.duration", unit="s")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        route = path if path in {"/mcp", "/tasks", "/health", "/requests"} else "other"
        started = perf_counter()
        status = 500

        async def forward(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        with self.tracer.start_as_current_span(
            "gateway.http", record_exception=False, set_status_on_exception=False
        ) as span:
            try:
                await self.app(scope, receive, forward)
            finally:
                labels = {"http.route": route, "http.response.status_code": status}
                span.set_attributes(labels)
                self.requests.add(1, labels)
                self.duration.record(perf_counter() - started, labels)
