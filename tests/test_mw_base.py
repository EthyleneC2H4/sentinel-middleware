"""纯 ASGI 中间件基类：scope 分发、body 缓冲、错误短路。"""
import json

import pytest

from sentinel.errors import ApiError
from sentinel.mw.base import Middleware, read_body, get_state


class PassThrough(Middleware):
    async def handle_http(self, scope, receive, send):
        await self.app(scope, receive, send)


def make_scope(path="/", method="GET"):
    return {
        "type": "http",
        "method": method,
        "path": path,
        "headers": [],
        "state": {},
    }


async def test_non_http_scope_passthrough_untouched():
    """lifespan 等 scope 必须原样透传，中间件不得拦截。"""
    seen = {}

    class App:
        async def __call__(self, scope, receive, send):
            seen["scope_type"] = scope["type"]

    app = PassThrough(App())
    await app({"type": "lifespan"}, None, None)
    assert seen["scope_type"] == "lifespan"


async def test_http_scope_reaches_handle_and_downstream():
    seen = {}

    class Inner(Middleware):
        async def handle_http(self, scope, receive, send):
            seen["inner_ran"] = True
            await self.app(scope, receive, send)

    async def app(scope, receive, send):
        seen["app_ran"] = True

    await Inner(app)(make_scope(), None, None)
    assert seen == {"inner_ran": True, "app_ran": True}


async def test_read_body_buffers_and_caches():
    """body 只能从 receive 读一次；第二次调用必须命中缓存。"""
    scope = make_scope(method="POST")
    calls = []

    async def receive():
        calls.append(1)
        return {"type": "http.request", "body": b'{"a":1}', "more_body": False}

    first = await read_body(scope, receive)
    second = await read_body(scope, receive)
    assert first == second == b'{"a":1}'
    assert len(calls) == 1  # 缓存生效


async def test_read_body_enforces_cap():
    scope = make_scope(method="POST")

    async def receive():
        return {"type": "http.request", "body": b"x" * 100, "more_body": False}

    with pytest.raises(ApiError) as exc:
        await read_body(scope, receive, cap=50)
    assert exc.value.code == "payload_too_large"
    assert exc.value.status == 413


async def test_get_state_is_stable_per_scope():
    scope = make_scope()
    s1 = get_state(scope)
    s1["k"] = "v"
    assert get_state(scope) is s1
