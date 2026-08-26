"""Audit 中间件（PLAN §4.4 M4 / 附录 B B2 失败语义）。

- 每个 HTTP 请求落一条 request.completed 事件（含 status、latency、trace_id）
- writer 失效时的语义：prod 拒绝(503 audit_unavailable)；bench 放行但打 X-Audit-Degraded
- /healthz 不进审计链
"""
from __future__ import annotations

import time

from sentinel.errors import ApiError
from sentinel.mw.base import Middleware, downstream_receive, get_state


class AuditMiddleware(Middleware):
    def __init__(self, app, *, auditor, unavailable_mode: str = "reject") -> None:
        super().__init__(app)
        self.auditor = auditor
        if unavailable_mode not in ("reject", "mark"):
            raise ValueError("unavailable_mode must be reject|mark")
        self.unavailable_mode = unavailable_mode  # prod=reject, bench=mark

    async def handle_http(self, scope, receive, send) -> None:
        if scope["path"] == "/healthz":
            await self.app(scope, downstream_receive(scope, receive), send)
            return

        state = get_state(scope)
        trace_id = state.get("trace_id")
        identity = state.get("identity")

        if self.auditor.unavailable:
            err = ApiError("audit_unavailable", "audit chain writer is down", trace_id=trace_id)
            if self.unavailable_mode == "reject":
                await self.send_error(send, err)
                return
            # bench：放行但打标，保证压测数据可甄别

        started = time.monotonic()
        status_box = {"status": 500}
        degraded_box = {"degraded": False}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status_box["status"] = message["status"]
                if degraded_box["degraded"]:
                    headers = list(message.get("headers", [])) + [(b"x-audit-degraded", b"1")]
                    message = {**message, "headers": headers}
            await send(message)

        if self.auditor.unavailable and self.unavailable_mode == "mark":
            degraded_box["degraded"] = True

        try:
            await self.app(scope, downstream_receive(scope, receive), send_wrapper)
        finally:
            latency_ms = (time.monotonic() - started) * 1000
            await self.auditor.emit(
                action="request.completed",
                tenant=identity.tenant if identity else None,
                user=identity.user if identity else None,
                tool=None,
                trace_id=trace_id,
                result_status=status_box["status"],
                latency_ms=latency_ms,
            )
