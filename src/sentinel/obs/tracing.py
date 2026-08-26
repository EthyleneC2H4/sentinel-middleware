"""OTel 分布式追踪（可选依赖，PLAN §4.3 Jaeger 加分项）。

降级语义：
- otel 未安装 / 未 configure_tracing：layer_span 为零依赖 no-op，请求链路零影响
- 已配置但 collector 停机：BatchSpanProcessor 异步导出失败不阻塞请求路径
  （§6 压测矩阵「全开但 Jaeger 停机」行的前提）

用法：create_app 在 config.observability.enabled 时调用 configure_tracing()；
mw/base.Middleware.__call__ 每层经 layer_span() 产生子 span（自动嵌套成树）。
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

# () -> Tracer；configure_tracing 装配，测试可替换（monkeypatch 此名字后调 reset）
_tracer_factory = None


def otel_available() -> bool:
    import importlib.util

    return importlib.util.find_spec("opentelemetry.sdk") is not None


def configure_tracing(*, service_name: str = "sentinel", otlp_endpoint: str | None = None) -> bool:
    """装配全局 TracerProvider。otel 缺失返回 False（调用方按需记录）。"""
    global _tracer_factory
    if not otel_available():
        return False
    from opentelemetry import trace
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    if otlp_endpoint:
        try:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            # 异步批量导出：collector 不可达只产生后台重试，不阻塞请求路径
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=otlp_endpoint)))
        except ImportError:  # pragma: no cover - 只装 sdk 不装 exporter 的组合
            pass
    if not isinstance(trace.get_tracer_provider(), TracerProvider):
        trace.set_tracer_provider(provider)
    _tracer_factory = lambda: trace.get_tracer("sentinel")  # noqa: E731
    return True


def reset_tracing() -> None:
    """回到 no-op 态（多实例装配与测试用）。"""
    global _tracer_factory
    _tracer_factory = None


def configured() -> bool:
    return _tracer_factory is not None


@contextmanager
def layer_span(name: str, attributes: dict[str, Any] | None = None) -> Iterator[Any]:
    """一层中间件的子 span。未启用时 yield None（no-op）。"""
    if _tracer_factory is None:
        yield None
        return
    tracer = _tracer_factory()
    with tracer.start_as_current_span(name, attributes=attributes or {}) as span:
        yield span


class InMemoryBridge:
    """测试桥：内存导出器 + 指定 provider 的 tracer（配合 monkeypatch _tracer_factory）。"""

    def __init__(self) -> None:
        from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

        self.exporter = InMemorySpanExporter()

    def tracer(self, provider):
        return provider.get_tracer("sentinel-test")

    def finished_spans(self) -> list:
        return list(self.exporter.get_finished_spans())
