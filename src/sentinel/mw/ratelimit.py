"""令牌桶限流与双段 token 预算（PLAN §4.2，附录 B B4）。

状态放置声明：演示形态固定 uvicorn 单 worker——令牌桶与预算计数器驻进程内存、
asyncio.Lock 保护；README 写明该部署约束。多 worker 时计数器需落 SQLite 原子 UPDATE(WAL)。

双段预算（消除「usage 回填」超额竞态）：
- pre_deduct：请求进入时按 max_tokens（缺省 len(message)//3+64 估算）预扣并记入 pending
- true_up：响应前按实际 usage 校正——used 增量 = actual − 本次 pending，多退少补
"""
from __future__ import annotations

import asyncio
import time as time_mod
from datetime import datetime, timezone

from sentinel.errors import ApiError
from sentinel.mw.base import Middleware, downstream_receive, get_state, read_body


class TokenBucket:
    """每 key 令牌桶：容量 burst，补充速率 rpm/60 每秒。"""

    def __init__(self, *, requests_per_minute: int, burst: int) -> None:
        self.rate = requests_per_minute / 60.0
        self.capacity = max(1, burst)
        self._state: dict[str, tuple[float, float]] = {}  # key -> (balance, last_ts)
        self._lock = asyncio.Lock()

    def try_consume(self, key: str, now: float) -> tuple[bool, float]:
        entry = self._state.get(key)
        if entry is None:
            self._state[key] = (self.capacity - 1, now)
            return True, 0.0
        balance, last = entry
        balance = min(self.capacity, balance + (now - last) * self.rate)
        if balance >= 1:
            self._state[key] = (balance - 1, now)
            return True, 0.0
        deficit = 1 - balance
        return False, deficit / self.rate

    async def consume(self, key: str, now: float | None = None) -> tuple[bool, float]:
        async with self._lock:
            return self.try_consume(key, now if now is not None else time_mod.monotonic())


def _today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def estimate_tokens(message: str | None, max_tokens: int | None) -> int:
    """B4：预扣额 = body.max_tokens；缺省按 len(message)//3+64 估算。"""
    if isinstance(max_tokens, int) and max_tokens > 0:
        return min(max_tokens, 1_000_000)
    return (len(message or "") // 3) + 64


class BudgetLedger:
    """每 key 每日 token 记账（内存态）。"""

    def __init__(self, *, default_daily: int, today=_today) -> None:
        self.default_daily = default_daily
        self.today = today
        self._used: dict[tuple[str, str], int] = {}
        self._pending: dict[tuple[str, str], int] = {}
        self._caps: dict[str, int] = {}  # key -> 首次预扣时的有效日限额

    def limit_for(self, identity) -> int:
        return identity.daily_token_budget or self.default_daily

    def remaining(self, key_hash: str, limit: int | None = None) -> int:
        cap = limit if limit is not None else self._caps.get(key_hash, self.default_daily)
        return cap - self._used.get((key_hash, self.today()), 0)

    def pre_deduct(self, key_hash: str, est: int, *, limit: int | None = None) -> None:
        slot = (key_hash, self.today())
        cap = limit if limit is not None else self.default_daily
        self._caps[key_hash] = cap
        used = self._used.get(slot, 0)
        if used + est > cap:
            raise ApiError(
                "budget_exceeded",
                f"daily token budget exceeded: used={used}, pre_deduct={est}, limit={cap}",
            )
        self._used[slot] = used + est
        self._pending[slot] = self._pending.get(slot, 0) + est

    def true_up(self, key_hash: str, actual: int) -> None:
        """以实际用量校正当日账本：冲销本笔 pending，多退少补。

        不做超限检查——实际溢出保留欠账，下一笔 pre_deduct 因余量不足被拒。
        """
        slot = (key_hash, self.today())
        pend = self._pending.pop(slot, 0)
        self._used[slot] = max(0, self._used.get(slot, 0) + actual - pend)


class RatelimitMiddleware(Middleware):
    """Auth 下游、Guardrail 上游。职责：限流 → 预算预扣 → （响应前）true-up。

    下游路由把 LLM 实际 usage 写入 scope state["llm_usage"]["total_tokens"]；
    中间件在响应收尾时完成双段记账的第二段。
    """

    def __init__(
        self,
        app,
        *,
        requests_per_minute: int,
        burst: int,
        budget_enabled: bool,
        clock=time_mod.monotonic,
    ) -> None:
        self.app = app
        self.bucket = TokenBucket(requests_per_minute=requests_per_minute, burst=burst)
        self.budget = BudgetLedger(default_daily=10**9) if budget_enabled else None
        self.clock = clock

    async def handle_http(self, scope, receive, send) -> None:
        state = get_state(scope)
        identity = state.get("identity")
        if identity is None:  # 匿名端点（如 /healthz）：不限流不计量
            await self.app(scope, downstream_receive(scope, receive), send)
            return
        key = identity.key_hash
        trace_id = state.get("trace_id")

        allowed, retry_after = await self.bucket.consume(key, self.clock())
        if not allowed:
            await self.send_error(
                send,
                ApiError(
                    "rate_limited",
                    f"rate limit exceeded, retry after {retry_after:.2f}s",
                    headers={"retry-after": f"{max(1, int(retry_after) + 1)}"},
                    trace_id=trace_id,
                ),
            )
            return

        pending_est = 0
        if self.budget is not None and scope["path"] == "/v1/chat":
            body = await read_body(scope, receive)
            try:
                import json as _json

                parsed = _json.loads(body or b"{}")
            except (_json.JSONDecodeError, UnicodeDecodeError):
                parsed = {}
            limit = self.budget.limit_for(identity)
            pending_est = estimate_tokens(parsed.get("message"), parsed.get("max_tokens"))
            try:
                self.budget.pre_deduct(key, pending_est, limit=limit)
            except ApiError as err:
                err.trace_id = trace_id
                err.headers = {
                    **err.headers,
                    "x-budget-remaining": str(max(0, self.budget.remaining(key, limit))),
                }
                await self.send_error(send, err)
                return

        status_box = {"status": 500}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status_box["status"] = message["status"]
            await send(message)

        try:
            await self.app(scope, downstream_receive(scope, receive), send_wrapper)
        finally:
            if self.budget is not None and pending_est:
                usage = state.get("llm_usage") or {}
                actual = int(usage.get("total_tokens") or 0)
                # 失败/无 usage 的请求按预扣额入账（保守），有 usage 按实计
                self.budget.true_up(key, actual if actual > 0 else pending_est)
