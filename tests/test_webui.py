"""Web UI 最小版（M6.5）：/v1/audit/tail 数据端点（鉴权）+ /ui 单页（匿名、零构建）。"""
from __future__ import annotations

import httpx
import pytest

from sentinel.testkit import ensure_jwt_env

ensure_jwt_env()


async def test_tail_endpoint_returns_newest_first(tmp_path):
    from sentinel.testkit import ALICE, build_app

    ctx = await build_app(tmp_path)
    try:
        transport = httpx.ASGITransport(app=ctx.app.asgi)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r0 = await c.post(
                "/v1/calc", json={"expr": "1+1"},
                headers={"X-API-Key": ctx.alice},
            )
            assert r0.status_code == 200
            r1 = await c.post(
                "/v1/calc", json={"expr": "2*3"},
                headers={"X-API-Key": ctx.alice},
            )
            assert r1.status_code == 200
            await ctx.app.gateway.auditor.flush_pending()  # 单写者异步落盘

            r = await c.get("/v1/audit/tail?n=2", headers={"X-API-Key": ctx.alice})
            assert r.status_code == 200
            body = r.json()
            assert body["n"] == 2
            events = body["events"]
            assert len(events) == 2  # 每次请求至少产生 request + tool.exec 两条，取尾 2 条
            # 新→旧排序：第一条比第二条新
            assert events[0]["ts"] >= events[1]["ts"]
            assert events[0]["prev_hash"] == events[1]["hash"]  # 链上相邻可互推
    finally:
        await ctx.app.aclose()


async def test_tail_requires_auth(tmp_path):
    from sentinel.testkit import build_app

    ctx = await build_app(tmp_path)
    try:
        transport = httpx.ASGITransport(app=ctx.app.asgi)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.get("/v1/audit/tail?n=5")
            assert r.status_code == 401
            assert r.json()["error"]["code"] == "unauthorized"
    finally:
        await ctx.app.aclose()


@pytest.mark.parametrize("path", ["/ui", "/healthz"])
async def test_ui_and_health_anonymous(tmp_path, path):
    """静态页与存活探针匿名可达；数据端点不匿名。"""
    from sentinel.testkit import build_app

    ctx = await build_app(tmp_path)
    try:
        transport = httpx.ASGITransport(app=ctx.app.asgi)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.get(path)
            assert r.status_code == 200
    finally:
        await ctx.app.aclose()


async def test_ui_page_is_self_contained_html(tmp_path):
    from sentinel.webui import render_index_html

    html = render_index_html()
    assert "<html" in html.lower()
    # 零构建：无外部资源引用（CSP 环境也必须能跑）
    for forbidden in ("src=http", 'src="http', "href=http", 'href="http', "@import"):
        assert forbidden not in html.lower()
    # 三大组件齐备：实时拦截流 / 哈希链浏览器 / 校验按钮
    for marker in ("audit-tail", "chain-view", "verify-btn"):
        assert marker in html
