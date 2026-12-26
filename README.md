<div align="center">

# Sentinel

**ASGI middleware for AI agents.** Inspect how a request is authenticated, rate-limited, checked and logged before it reaches an agent.

[Local checks](#local-checks) · [Integration](INTEGRATION.md) · [Verification runs](https://github.com/EthyleneC2H4/sentinel-middleware/actions/workflows/ci.yml) · [简体中文](README.zh-CN.md)

</div>

## Follow a request

| Layer | Decision | Implementation |
| --- | --- | --- |
| 1 · Authentication | Who is calling and which tools may they use? | [Auth middleware](src/sentinel/mw/auth.py) |
| 2 · Rate limit | Is this request within the configured budget? | [Limiter](src/sentinel/mw/ratelimit.py) |
| 3 · Guardrails | What needs review or filtering? | [Guardrail middleware](src/sentinel/mw/guardrail.py) |
| 4 · Audit | What should the service record? | [Audit middleware](src/sentinel/mw/audit.py) |

Tool execution has its own [sandbox interface](docs/RFC-sandbox-interface.md). The local subprocess backend offers limited isolation. Use trusted examples for local exploration.

## Local checks

Use Python 3.11+ and uv. This selection covers authentication, rate limits and tracing. It needs no live model endpoint.

```bash
git clone https://github.com/EthyleneC2H4/sentinel-middleware.git
cd sentinel-middleware
uv sync --frozen --extra otel
uv run --frozen --extra otel pytest -q tests/test_auth.py tests/test_ratelimit.py tests/test_tracing.py
```

> **Verification status.** The [recorded CI failure](https://github.com/EthyleneC2H4/sentinel-middleware/actions/runs/51605456062) occurred during test collection without OpenTelemetry. The commands above explicitly install `otel`. Docker isolation checks have a separate unresolved failure, so the selected tests alone do not establish sandbox isolation.

## Start the local service

Use a temporary secret for the local demonstration. Keep the example configuration and sample credentials off public networks.

```bash
export SENTINEL_JWT_SECRET="$(openssl rand -hex 32)"
uv run --frozen --extra otel python -m sentinel.serve --config config/sentinel.yaml --host 127.0.0.1 --port 8000
```

In a second terminal run `curl -fsS http://127.0.0.1:8000/healthz`. For the full suite, use the [Docker workflow](.github/workflows/ci.yml) on a code pull request or run it manually.

[Configuration](config/sentinel.yaml) · [Architecture and limits](docs/guide.md) · [Evaluation report](report/report.md) · [Dataset notes](data/CARD.md)
