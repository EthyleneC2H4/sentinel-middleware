"""统一错误信封与 ApiError 行为。"""
import json

from sentinel.errors import ApiError, error_body


def test_api_error_carries_code_status_message():
    err = ApiError("rate_limited", "too many requests", status=429)
    assert err.code == "rate_limited"
    assert err.status == 429
    assert err.message == "too many requests"


def test_error_body_shape():
    body = error_body("unauthorized", "missing key", trace_id="abc123")
    assert set(body.keys()) == {"error"}
    assert body["error"]["code"] == "unauthorized"
    assert body["error"]["message"] == "missing key"
    assert body["error"]["trace_id"] == "abc123"
    # 必须是可 JSON 序列化的紧凑结构（审计/日志直接复用）
    json.dumps(body)


def test_error_body_without_trace_id():
    body = error_body("internal", "boom")
    assert body["error"]["trace_id"] is None


async def test_api_error_rendered_as_asgi_response():
    from sentinel.mw.base import Middleware

    err = ApiError("forbidden", "tool not allowed", status=403, trace_id="t1")

    async def downstream(scope, receive, send):  # pragma: no cover - 不应被调用
        raise AssertionError("downstream must not run")

    sent = []

    async def receive():
        return {"type": "http.request"}

    async def send(message):
        sent.append(message)

    await Middleware.send_error(send, err)
    start = sent[0]
    assert start["type"] == "http.response.start"
    assert start["status"] == 403
    headers = dict((k.decode().lower(), v.decode()) for k, v in start["headers"])
    assert headers["content-type"] == "application/json"
    body = json.loads(sent[1]["body"])
    assert body["error"]["code"] == "forbidden"
    assert body["error"]["trace_id"] == "t1"
