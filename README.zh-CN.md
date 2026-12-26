<div align="center">

# Sentinel

**面向智能体的 ASGI 中间件。** 跟踪一次请求，了解服务在调用智能体前如何鉴权、限流、检查内容并记录审计信息。

[本地检查](#本地检查) · [接入指南](INTEGRATION.md) · [验证记录](https://github.com/EthyleneC2H4/sentinel-middleware/actions/workflows/ci.yml) · [English](README.md)

</div>

## 跟踪一次请求

| 环节 | 要解决的问题 | 实现 |
| --- | --- | --- |
| 1 · 鉴权 | 谁在调用，可以使用哪些工具？ | [身份与权限](src/sentinel/mw/auth.py) |
| 2 · 限流 | 请求是否超过当前额度？ | [限流器](src/sentinel/mw/ratelimit.py) |
| 3 · 内容检查 | 哪些内容需要审查或过滤？ | [规则检查](src/sentinel/mw/guardrail.py) |
| 4 · 审计 | 服务需要留下哪些记录？ | [审计中间件](src/sentinel/mw/audit.py) |

工具执行使用独立的[沙箱接口](docs/RFC-sandbox-interface.md)。本地子进程的隔离能力有限，请使用可信示例体验。

## 本地检查

准备 Python 3.11+ 和 uv。以下测试覆盖鉴权、限流和追踪，无需接入在线模型。

```bash
git clone https://github.com/EthyleneC2H4/sentinel-middleware.git
cd sentinel-middleware
uv sync --frozen --extra otel
uv run --frozen --extra otel pytest -q tests/test_auth.py tests/test_ratelimit.py tests/test_tracing.py
```

> **验证状态**　[已记录的 CI 失败](https://github.com/EthyleneC2H4/sentinel-middleware/actions/runs/51605456062)发生在缺少 OpenTelemetry 的测试收集阶段。上述命令显式安装 `otel`。Docker 隔离验收另有一项未解决的失败，这组测试通过不能证明沙箱隔离有效。

## 启动本地服务

为本次演示生成临时密钥。示例配置和示例凭据仅适合本地使用，请勿向公网开放。

```bash
export SENTINEL_JWT_SECRET="$(openssl rand -hex 32)"
uv run --frozen --extra otel python -m sentinel.serve --config config/sentinel.yaml --host 127.0.0.1 --port 8000
```

在另一个终端运行 `curl -fsS http://127.0.0.1:8000/healthz`。完整 [Docker 检查](.github/workflows/ci.yml)由涉及代码的 PR 触发，也可手动运行。

[示例配置](config/sentinel.yaml) · [架构与运行边界](docs/guide.zh-CN.md) · [评测报告](report/report.md) · [数据说明](data/CARD.md)
