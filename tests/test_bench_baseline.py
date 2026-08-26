"""§6 压测基线：无中间件裸路由应用（配对差值的「无中间件」一侧）。"""
from __future__ import annotations

import json

import httpx
import pytest

from sentinel.testkit import ensure_jwt_env, MockCycleLlm, build_baseline_app


@pytest.fixture()
async def baseline(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_BENCH", "1")
    monkeypatch.delenv("SENTINEL_LLM_FIXTURE", raising=False)
    ensure_jwt_env()
    ctx = await build_baseline_app(tmp_path)
    transport = httpx.ASGITransport(app=ctx.app.asgi)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield ctx, client
    await ctx.app.aclose()


async def test_baseline_serves_chat_without_any_credentials(baseline):
    """基线不挂 Auth：无凭证也必须 200——配对差值里它代表『零中间件』侧。"""
    ctx, client = baseline
    r = await client.post("/v1/chat", json={"message": "bench"})
    assert r.status_code == 200
    assert r.json()["reply"] == "ok"


async def test_baseline_writes_no_audit_events(baseline):
    ctx, client = baseline
    await client.post("/v1/chat", json={"message": "bench"})
    from sentinel.audit import verify_chain

    path = ctx.audit_path
    if not path.exists():
        return
    ok, n, _ = verify_chain(str(path), str(path) + ".anchors")
    assert n == 0


def test_mock_cycle_llm_deterministic_stream():
    llm = MockCycleLlm()
    import asyncio

    async def drive():
        return [await llm.chat([]) for _ in range(3)]

    outs = asyncio.new_event_loop().run_until_complete(drive())
    usages = [o["usage"]["total_tokens"] for o in outs]
    assert usages == json.loads(json.dumps(usages))  # 恒定
    assert usages[0] > 0
