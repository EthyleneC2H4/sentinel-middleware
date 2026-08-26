"""认证与授权：key 签发/JWT/RBAC/吊销即时生效/中间件信封。"""
import json

import pytest

from sentinel.auth import (
    AuthStore,
    Identity,
    generate_api_key,
    issue_jwt,
    require_tool,
)
from sentinel.errors import ApiError


@pytest.fixture()
def store(tmp_path):
    s = AuthStore(tmp_path / "auth.db")
    s.init()
    return s


@pytest.fixture()
def identity(store):
    store.create_tenant("acme")
    store.create_user("acme", "alice")
    raw = store.create_key("acme", "alice", allowlist=["calc", "run_code"])
    return raw, store.verify_key(raw)


# ---------- 存储层 ----------

def test_create_and_verify_key(store):
    store.create_tenant("t")
    store.create_user("t", "u")
    raw = store.create_key("t", "u", allowlist=["calc"])
    assert raw.startswith("sk-")
    ident = store.verify_key(raw)
    assert ident is not None
    assert ident.tenant == "t" and ident.user == "u"
    assert ident.allowlist == {"calc"}


def test_wrong_or_unknown_key_rejected(store):
    store.create_tenant("t")
    store.create_user("t", "u")
    raw = store.create_key("t", "u", allowlist=[])
    assert store.verify_key(raw) is not None
    assert store.verify_key("sk-not-a-real-key") is None
    assert store.verify_key(generate_api_key()) is None  # 高熵随机串不撞库


def test_revocation_is_immediate(store):
    store.create_tenant("t")
    store.create_user("t", "u")
    raw = store.create_key("t", "u", allowlist=[])
    store.revoke_key(raw)
    assert store.verify_key(raw) is None


def test_per_key_quota_fields_roundtrip(store):
    store.create_tenant("t")
    store.create_user("t", "u")
    raw = store.create_key(
        "t", "u", allowlist=["calc"], requests_per_minute=120, daily_token_budget=5000
    )
    ident = store.verify_key(raw)
    assert ident.requests_per_minute == 120
    assert ident.daily_token_budget == 5000


# ---------- JWT ----------

def test_jwt_roundtrip_and_revocation(store, monkeypatch):
    monkeypatch.setenv("SENTINEL_JWT_SECRET", "test-secret-32-bytes-long!!!!!!!")
    store.create_tenant("t")
    store.create_user("t", "u")
    raw = store.create_key("t", "u", allowlist=["calc"])

    token = issue_jwt(store.verify_key(raw), ttl_hours=1, secret="test-secret-32-bytes-long!!!!!!!")
    ident = store.verify_jwt(token, secret="test-secret-32-bytes-long!!!!!!!", store=store)
    assert ident is not None and ident.allowlist == {"calc"}

    # 吊销底层 key 后，由它签发的 JWT 必须立即失效
    store.revoke_key(raw)
    assert store.verify_jwt(token, secret="test-secret-32-bytes-long!!!!!!!", store=store) is None


def test_expired_jwt_rejected(store, monkeypatch):
    store.create_tenant("t")
    store.create_user("t", "u")
    raw = store.create_key("t", "u", allowlist=[])
    token = issue_jwt(store.verify_key(raw), ttl_hours=-1, secret="expired-test-secret-0123456789abcdef")
    assert store.verify_jwt(token, secret="expired-test-secret-0123456789abcdef", store=store) is None


def test_jwt_bad_signature_rejected(store):
    assert store.verify_jwt("eyJhbGciOiJIUzI1NiJ9.forged.sig", secret="x" * 32, store=store) is None


# ---------- RBAC ----------

def test_require_tool_allowlist_enforced():
    ident = Identity(
        tenant="t", user="u", key_hash="h", allowlist={"calc"}, requests_per_minute=None, daily_token_budget=None
    )
    require_tool(ident, "calc")  # 不抛
    with pytest.raises(ApiError) as exc:
        require_tool(ident, "run_code")
    assert exc.value.code == "authz.denied"
    assert exc.value.status == 403


# ---------- 中间件 ----------

class _Capture:
    """下游替身：记录 scope 并发出最小合法响应（供 send 包装层注入头）。"""

    def __init__(self):
        self.scope = None

    async def __call__(self, scope, receive, send):
        self.scope = scope
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})


async def _drive(mw, headers: list[tuple]):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/chat",
        "headers": headers,
        "state": {},
        "query_string": b"",
    }
    await mw(scope, receive, send)
    return scope, sent


async def test_middleware_rejects_missing_credentials(store, monkeypatch):
    from sentinel.mw.auth import AuthMiddleware

    monkeypatch.setenv("SENTINEL_JWT_SECRET", "x" * 32)
    cap = _Capture()
    mw = AuthMiddleware(cap, store=store, secret="x" * 32)

    _, sent = await _drive(mw, [])
    assert sent[0]["status"] == 401
    body = json.loads(sent[1]["body"])
    assert body["error"]["code"] == "unauthorized"
    assert cap.scope is None  # 未放行到下游


async def test_middleware_accepts_valid_key_and_stamps_trace(store):
    from sentinel.mw.auth import AuthMiddleware

    store.create_tenant("t")
    store.create_user("t", "u")
    raw = store.create_key("t", "u", allowlist=["calc"])
    cap = _Capture()
    mw = AuthMiddleware(cap, store=store, secret="x" * 32)

    scope, sent = await _drive(mw, [(b"authorization", f"Bearer {raw}".encode())])
    assert cap.scope is not None
    ident = scope["state"]["identity"]
    assert ident.user == "u"
    trace_id = scope["state"]["trace_id"]
    assert len(trace_id) == 32
    # X-Trace-ID 回显在响应头里
    start_headers = dict((k.decode().lower(), v.decode()) for k, v in sent[0]["headers"])
    assert start_headers["x-trace-id"] == trace_id


async def test_middleware_rejects_garbage_bearer(store):
    from sentinel.mw.auth import AuthMiddleware

    mw = AuthMiddleware(_Capture(), store=store, secret="x" * 32)
    _, sent = await _drive(mw, [(b"authorization", b"Bearer eyJbogus.token.value")])
    assert sent[0]["status"] == 401
