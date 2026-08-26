"""纯 ASGI 中间件基类与共享工具（PLAN.md 附录 B/B1-B5 的落点）。

设计要点：
- 不用 starlette.BaseHTTPMiddleware：其 receive/send 包装有流式与后台任务的已知坑，
  且额外开销会污染 <15ms 指标。
- body 缓冲挂在 scope["state"] 上，供 guardrail（入站扫描）、ratelimit（预算预扣）、
  audit（args_digest）复用，保证只消费一次 receive。
- 中间件自身抛出的 ApiError 由本基类统一短路渲染为错误信封，
  不依赖内层 FastAPI 的 exception handler（它在链路最内层）。
"""
from __future__ import annotations

import abc
import json
from typing import Any

from sentinel.errors import ApiError, error_body

DEFAULT_BODY_CAP = 1 * 1024 * 1024  # 1MB


def get_state(scope: dict) -> dict:
    """请求级共享状态；同一 scope 恒定返回同一 dict。"""
    state = scope.get("state")
    if state is None:
        state = {}
        scope["state"] = state
    return state


async def read_body(scope: dict, receive, cap: int = DEFAULT_BODY_CAP) -> bytes:
    """读取并缓存完整请求体；超上限抛 payload_too_large。幂等可重入。

    关键：缓存后将 scope["receive"] 替换为「一次性回放」版本——
    否则内层 Starlette/FastAPI 再调 receive 会永远阻塞（事件已被上游消费）。
    """
    state = get_state(scope)
    if "body" in state:
        return state["body"]
    chunks: list[bytes] = []
    total = 0
    while True:
        event = await receive()
        if event["type"] != "http.request":
            break
        total += len(event.get("body", b""))
        if total > cap:
            raise ApiError("payload_too_large", f"body exceeds {cap} bytes")
        chunks.append(event.get("body", b""))
        if not event.get("more_body"):
            break
    body = b"".join(chunks)
    state["body"] = body

    served = {"done": False}

    async def replaying_receive():
        if not served["done"]:
            served["done"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    scope["receive"] = replaying_receive
    return body


def downstream_receive(scope: dict, receive):
    """下游应使用的 receive：read_body 缓冲后 scope["receive"] 是回放版。

    Starlette 的 Request(scope, receive) 取的是链路逐层传递的**参数**而非
    scope["receive"]——因此任何缓冲过 body 的中间件若把原始 receive 继续
    往下传，内层 FastAPI 会在已耗尽的 receive 上永久阻塞（死锁）。
    所有 self.app(...) 调用点必须经由本函数取 receive。
    """
    return scope.get("receive", receive)


def json_body(scope: dict) -> dict[str, Any]:
    """从已缓冲的 body 解析 JSON 对象；解析失败抛 invalid_request。"""
    raw = get_state(scope).get("body")
    if not raw:
        raise ApiError("payload_too_large", "empty body")
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ApiError("injection_blocked", "malformed json body") from None
    if not isinstance(parsed, dict):
        raise ApiError("payload_too_large", "json object expected")
    return parsed


class Middleware(abc.ABC):
    """纯 ASGI 中间件基类：非 http scope 原样透传；http 进 handle_http。

    子类 handle_http 内抛出的 ApiError 在此统一渲染为错误信封；
    其他异常包装为 internal（trace_id 尽力回填）。
    双重渲染守卫：Starlette ServerErrorMiddleware 对未处理异常「先发 500 再重抛」，
    异常穿出 FastAPI 后若外层再渲染就是第二个 response.start（ASGI 违约）。
    因此经 guarded_send 探测响应是否已开始——已开始则让出渲染权。
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        from sentinel.obs.tracing import layer_span

        state0 = scope.get("state") or {}
        attrs = {
            "http.method": scope.get("method"),
            "http.target": scope.get("path"),
            "sentinel.layer": type(self).__name__,
            **({"sentinel.trace_id": tid} if (tid := state0.get("trace_id")) else {}),
        }
        started = {"response": False}

        async def guarded_send(message):
            if message["type"] == "http.response.start":
                started["response"] = True
            await send(message)

        with layer_span(f"sentinel.{type(self).__name__}", attrs):
            try:
                await self.handle_http(scope, receive, guarded_send)
            except Exception as err:  # noqa: BLE001 - 边界兜底，保持信封形状
                if started["response"]:
                    return  # 下游（含 Starlette 兜底）已响应：协议上只能让出
                if isinstance(err, ApiError):
                    err.trace_id = err.trace_id or get_state(scope).get("trace_id")
                    await self.send_error(send, err)
                else:
                    trace_id = get_state(scope).get("trace_id")
                    await self.send_error(send, ApiError("internal", repr(err), trace_id=trace_id))

    @abc.abstractmethod
    async def handle_http(self, scope, receive, send) -> None: ...

    @staticmethod
    async def send_json(send, status: int, obj: Any, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode()
        await send_json_bytes(send, status, body, headers)

    @staticmethod
    async def send_error(send, err: ApiError) -> None:
        body = json.dumps(error_body(err.code, err.message, err.trace_id), ensure_ascii=False).encode()
        await send_json_bytes(send, err.status, body, err.headers)


async def send_json_bytes(send, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
    header_list = [(b"content-type", b"application/json")]
    for k, v in (headers or {}).items():
        header_list.append((k.lower().encode(), v.encode()))
    await send({"type": "http.response.start", "status": status, "headers": header_list})
    await send({"type": "http.response.body", "body": body})
