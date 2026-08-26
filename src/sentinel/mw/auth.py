"""Auth 中间件（PLAN.md §4.1 / §2.5）：凭证校验 → 租户解析 → trace_id 盖章。

链路最外层。职责：
- 校验 Authorization: Bearer <sk-…|eyJ…> 或 X-API-Key；401 统一信封
- 生成 trace_id（uuid4().hex，不信任客户端传入），写 scope state 并以
  X-Trace-ID 响应头回显——audit 与 OTel 经共享 state 关联
"""
from __future__ import annotations

from sentinel.auth import AuthStore, new_trace_id
from sentinel.mw.base import Middleware, downstream_receive, get_state


def _extract_credential(scope) -> str | None:
    headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
    api_key = headers.get("x-api-key")
    if api_key:
        return api_key.strip()
    authz = headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        return authz[7:].strip()
    return None


class AuthMiddleware(Middleware):
    def __init__(self, app, *, store: AuthStore, secret: str) -> None:
        super().__init__(app)
        self.store = store
        self.secret = secret

    # 匿名可达集合：存活探针 + 静态 UI 页面本体（不含任何数据；
    # 页面的数据请求仍逐条经本中间件鉴权）
    ANONYMOUS_PATHS = frozenset({"/healthz", "/ui"})

    async def handle_http(self, scope, receive, send) -> None:
        if scope["path"] in self.ANONYMOUS_PATHS:
            await self.app(scope, downstream_receive(scope, receive), send)
            return

        state = get_state(scope)
        trace_id = new_trace_id()
        state["trace_id"] = trace_id

        credential = _extract_credential(scope)
        if not credential:
            await self.reject(send, trace_id, "missing credentials")
            return

        if credential.startswith("sk-"):
            identity = self.store.verify_key(credential)
        else:  # JWT（eyJ… 开头等）
            identity = self.store.verify_jwt(credential, secret=self.secret, store=self.store)
        if identity is None:
            await self.reject(send, trace_id, "invalid or revoked credential")
            return

        state["identity"] = identity
        await self.app(
            scope, downstream_receive(scope, receive), send_with_trace(send, trace_id)
        )

    async def reject(self, send, trace_id: str, message: str) -> None:
        from sentinel.errors import ApiError

        await self.send_error(send, ApiError("unauthorized", message, trace_id=trace_id))


def send_with_trace(send, trace_id: str):
    """包装 send：向 http.response.start 注入 X-Trace-ID（不覆盖同名头）。"""

    async def wrapped(message):
        if message["type"] == "http.response.start":
            headers = list(message.get("headers", []))
            if not any(k.lower() == b"x-trace-id" for k, _ in headers):
                headers.append((b"x-trace-id", trace_id.encode()))
            message = {**message, "headers": headers}
        await send(message)

    return wrapped
