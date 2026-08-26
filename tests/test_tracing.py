"""OTel 追踪（可降级）：otel 未安装时全链路 no-op；安装后断言 span 树与属性。"""
from __future__ import annotations

import pytest

from sentinel.obs.tracing import layer_span, otel_available


async def test_noop_path_works_without_configuration():
    """未 configure（或 otel 缺失）时 layer_span 必须是零依赖 no-op（yield None）。"""
    with layer_span("sentinel.X", {"k": "v"}) as span:
        assert span is None  # no-op 语义：无 tracer 时零开销直通
    # 无异常即通过；不要求任何导出


@pytest.mark.skipif(not otel_available(), reason="需要 otel 可选依赖（uv sync --extra otel）")
async def test_layer_spans_nest_under_single_root(tmp_path, monkeypatch):
    """四层中间件各产一个子 span，挂同一根下；属性带应用层 trace_id。"""
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    from sentinel.obs import tracing as tracing_mod
    from sentinel.obs.tracing import InMemoryBridge

    bridge = InMemoryBridge()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(bridge.exporter))
    monkeypatch.setattr(tracing_mod, "_tracer_factory", lambda: bridge.tracer(provider))

    from sentinel.testkit import build_app, ensure_jwt_env

    ensure_jwt_env()
    ctx = await build_app(tmp_path / "full", guardrail_enabled=False)
    try:
        import httpx

        transport = httpx.ASGITransport(app=ctx.app.asgi)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.post("/v1/calc", json={"expr": "1+1"}, headers={"X-API-Key": ctx.alice})
            assert r.status_code == 200
        spans = bridge.finished_spans()
    finally:
        await ctx.app.aclose()

    names = [s.name for s in spans]
    for layer in ("AuthMiddleware", "RatelimitMiddleware", "AuditMiddleware"):
        assert f"sentinel.{layer}" in names
    # 嵌套结构：恰好一个根（无父），其余 span 有祖先
    roots = [s for s in spans if s.parent is None]
    assert len(roots) == 1
    assert any(s.attributes.get("sentinel.trace_id") for s in spans)
