"""令牌桶限流 + 双段 token 预算（PLAN §4.2 / 附录 B B4）。"""
import asyncio
import json

import pytest

from sentinel.errors import ApiError
from sentinel.mw.ratelimit import BudgetLedger, TokenBucket


# ---------- 令牌桶 ----------

def make_bucket(**kw):
    t = [1000.0]  # 可注入时钟
    return TokenBucket(**kw), (lambda: t[0]), (lambda d: t.__setitem__(0, d))


def test_burst_exhaustion_then_retry_after():
    bucket, now, _ = make_bucket(requests_per_minute=60, burst=10)
    for _ in range(10):
        allowed, retry = bucket.try_consume("k", now())
        assert allowed
    allowed, retry = bucket.try_consume("k", now())
    assert not allowed
    assert retry > 0  # Retry-After 秒数


def test_refill_over_time():
    bucket, now, set_now = make_bucket(requests_per_minute=60, burst=10)
    for _ in range(10):
        bucket.try_consume("k", now())
    assert bucket.try_consume("k", now())[0] is False
    set_now(now() + 10)  # 60/min = 1/s → 10s 回满 10 个
    allowed, _ = bucket.try_consume("k", now())
    assert allowed


def test_keys_are_isolated():
    bucket, now, _ = make_bucket(requests_per_minute=60, burst=1)
    assert bucket.try_consume("a", now())[0]
    assert bucket.try_consume("a", now())[0] is False
    assert bucket.try_consume("b", now())[0]  # 异 key 误伤数为 0


async def test_concurrent_drain_never_overdraws():
    """并发打桶：放行数不得超过容量（§4.2 数值化验收的单元级保证）。"""
    bucket, now, _ = make_bucket(requests_per_minute=60, burst=20)
    results = await asyncio.gather(*(asyncio.to_thread(bucket.try_consume, "k", now()) for _ in range(200)))
    allowed = sum(1 for ok, _ in results if ok)
    assert allowed == 20
    assert all(retry > 0 for ok, retry in results if not ok)


# ---------- 双段预算 ----------

def make_ledger():
    day = ["2026-08-26"]
    return BudgetLedger(default_daily=1000, today=lambda: day[0]), day


def test_pre_deduct_within_budget():
    ledger, _ = make_ledger()
    ledger.pre_deduct("k", est=600)
    assert ledger.remaining("k") == 400


def test_pre_deduct_over_budget_raises_402():
    ledger, _ = make_ledger()
    ledger.pre_deduct("k", est=800)
    with pytest.raises(ApiError) as exc:
        ledger.pre_deduct("k", est=300)
    assert exc.value.code == "budget_exceeded"
    assert exc.value.status == 402


def test_true_up_refunds_difference():
    """预扣 600、实际用量 250 → 多退 350；账本以实际用量为准。"""
    ledger, _ = make_ledger()
    ledger.pre_deduct("k", est=600)
    ledger.true_up("k", actual=250)
    assert ledger.remaining("k") == 750


def test_true_up_charges_extra():
    ledger, _ = make_ledger()
    ledger.pre_deduct("k", est=100)
    ledger.true_up("k", actual=400)
    assert ledger.remaining("k") == 600


def test_daily_window_resets():
    ledger, day = make_ledger()
    ledger.pre_deduct("k", est=1000)
    assert ledger.remaining("k") == 0
    day[0] = "2026-08-27"
    assert ledger.remaining("k") == 1000  # 新的一天重新计


def test_per_key_isolation():
    ledger, _ = make_ledger()
    ledger.pre_deduct("k1", est=1000)
    assert ledger.remaining("k2") == 1000


# ---------- 中间件行为 ----------

class _Echo:
    """下游替身：回显 identity 与中间件预扣状态，并模拟路由写入实际 usage。"""

    def __init__(self, actual_usage=None):
        self.actual_usage = actual_usage
        self.seen_state = None

    async def __call__(self, scope, receive, send):
        from sentinel.mw.base import get_state

        self.seen_state = get_state(scope)
        if self.actual_usage is not None:
            get_state(scope)["llm_usage"] = self.actual_usage
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})


def _drive_scope(path="/v1/chat", body=b'{"message":"hi","max_tokens":100}'):
    return {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": [(b"content-type", b"application/json")],
        "state": {},
        "query_string": b"",
    }


async def _run_mw(mw, scope):
    sent = []

    async def receive():
        return {"type": "http.request", "body": scope_state_body(scope), "more_body": False}

    def scope_state_body(s):
        return b'{"message":"hi","max_tokens":100}'

    async def send(m):
        sent.append(m)

    await mw(scope, receive, send)
    return sent


def make_identity(rpm=None, budget=None):
    from sentinel.auth import Identity

    return Identity(
        tenant="t",
        user="u",
        key_hash="h",
        allowlist=frozenset({"calc"}),
        requests_per_minute=rpm,
        daily_token_budget=budget,
    )


async def test_middleware_429_envelope_and_header():
    from sentinel.mw.ratelimit import RatelimitMiddleware

    t = [1000.0]
    mw = RatelimitMiddleware(
        _Echo(),
        requests_per_minute=60,
        burst=1,
        budget_enabled=False,
        clock=lambda: t[0],
    )
    ident = make_identity()

    s1 = _drive_scope("/v1/calc", b"{}")
    s1["state"]["identity"] = ident
    s1["state"]["trace_id"] = "tr"
    sent = await _run_mw(mw, s1)
    assert sent[0]["status"] == 200  # 第一发通过

    s2 = _drive_scope("/v1/calc", b"{}")
    s2["state"]["identity"] = ident
    s2["state"]["trace_id"] = "tr"
    sent = await _run_mw(mw, s2)
    assert sent[0]["status"] == 429
    headers = dict((k.decode().lower(), v.decode()) for k, v in sent[0]["headers"])
    assert "retry-after" in headers
    assert json.loads(sent[1]["body"])["error"]["code"] == "rate_limited"


async def test_middleware_budget_prededuct_and_trueup():
    """预扣按 max_tokens=100；下游写入实际 usage=30 → 多退。"""
    from sentinel.mw.ratelimit import RatelimitMiddleware

    echo = _Echo(actual_usage={"total_tokens": 30})
    t = [1000.0]
    mw = RatelimitMiddleware(echo, requests_per_minute=1000, burst=100, budget_enabled=True, clock=lambda: t[0])
    ident = make_identity(budget=100)

    s1 = _drive_scope()
    s1["state"]["identity"] = ident
    s1["state"]["trace_id"] = "tr"
    await _run_mw(mw, s1)
    assert mw.budget.remaining("h") == 70  # 100 - 实际30，而非 100-预扣100

    # 再来一笔超过余量的请求 → 402
    s2 = _drive_scope(body=b'{"message":"hi","max_tokens":500}')
    s2["state"]["identity"] = ident
    s2["state"]["trace_id"] = "tr"

    async def receive():
        return {"type": "http.request", "body": b'{"message":"hi","max_tokens":500}', "more_body": False}

    sent = []

    async def send(m):
        sent.append(m)

    await mw(s2, receive, send)
    assert sent[0]["status"] == 402
    body = json.loads(sent[1]["body"])
    assert body["error"]["code"] == "budget_exceeded"
