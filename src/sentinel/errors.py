"""统一错误信封（PLAN.md §2.5）。

所有非 2xx 响应体形如 {"error": {"code", "message", "trace_id"}}。
code 枚举见 ApiError.CODE_STATUS 的键。
"""
from __future__ import annotations

from typing import Any

# code -> 默认 HTTP 状态码；新增错误码必须登记在此
CODE_STATUS: dict[str, int] = {
    "unauthorized": 401,
    "forbidden": 403,
    "authz.denied": 403,
    "invalid_request": 400,
    "rate_limited": 429,
    "budget_exceeded": 402,
    "injection_blocked": 400,
    "payload_too_large": 413,
    "sandbox_unavailable": 503,
    "audit_unavailable": 503,
    "internal": 500,
}


class ApiError(Exception):
    """携带信封语义的中间件层异常：被各中间件捕获后渲染为统一 JSON。"""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        headers: dict[str, str] | None = None,
        trace_id: str | None = None,
    ) -> None:
        if code not in CODE_STATUS:
            raise ValueError(f"unknown error code: {code}")
        self.code = code
        self.message = message
        self.status = status if status is not None else CODE_STATUS[code]
        self.headers = headers or {}
        self.trace_id = trace_id
        super().__init__(f"[{code}] {message}")


def error_body(code: str, message: str, trace_id: str | None = None) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "trace_id": trace_id}}
