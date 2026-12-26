# Sentinel · Middleware and operating limits

[Project home](../README.md) · [简体中文](guide.zh-CN.md)

## Highlights

| Capability | What you get | Proof |
|---|---|---|
| 🔐 Auth & RBAC | API-key / JWT, per-user tool allowlists, tenant isolation | `tests/test_auth*.py` |
| ⏱ Rate limit & budget | Token bucket + dual-phase daily token accounting with true-up | dedicated rpm=60 cases |
| 🚧 Injection guardrail | Rules ∪ optional ML backend (`rules\|ml\|hybrid`), three checkpoints | P = 0.965 on public datasets |
| 🧾 Tamper-evident audit | JSONL hash chain, anchors anti-truncation, crash-safe rechain, one-command verify | kill-switch demo |
| 📦 Sandboxed execution | Docker backend (hard isolation) / restricted subprocess (best-effort) | Layer-A docker tier |
| 🌐 Controlled egress | The single network channel: host allowlist before fetch, redaction before send | search-channel attack cases |
| 🔭 OpenAI passthrough | `/v1/chat/completions` + `/v1/responses` (Responses API) with shape conversion | live codex transcript |
| 🖥 Web console & OTel | Zero-build UI: live interception feed, chain explorer, verify button; optional tracing | served at `/ui` |

**Overhead: ~0.033 ms per request** (95% bootstrap CI excludes zero across concurrency 1/10/50) — under 0.01% of a realistic LLM round-trip.

## Architecture

```
client ──▶ Auth ──▶ Ratelimit ──▶ Guardrail ──▶ Audit ──▶ FastAPI routes
           key/JWT   token bucket   injection scan    JSONL hash      /v1/chat  /v1/calc
           trace_id  token budget   (checkpoint a)    chain audit     /v1/search  /v1/audit/*
                                                                │
                                              Agent loop: LLM ⇄ tools
                                                ├─ RBAC check (per-call allowlist)
                                                ├─ argument injection scan (checkpoint b)
                                                ├─ trusted tools: calc · search (controlled egress)
                                                └─ untrusted run_code ──▶ sandbox
                                                     (docker --network none --read-only
                                                      | restricted_subprocess best-effort)
```

Pure ASGI middleware classes (no `BaseHTTPMiddleware`); the request body is buffered once and replayed downstream. Errors render as one uniform envelope `{"error": {"code", "message", "trace_id"}}` with `X-Trace-ID` echoed back. Audit records chain as `sha256(prev_hash + canonical_json(record))`; anchor files guard against tail truncation and startup recovery re-chains after crashes.

## Performance

Paired-difference protocol: identical deterministic request streams against full-stack vs no-middleware baseline, rank-paired diffs, bootstrap 95% CI (seed 42, B=2000), in-process ASGI transport.

| Concurrency | Overhead mean (ms, 95% CI) |
|---|---|
| 1 | 0.033 [0.024, 0.042] |
| 10 | 0.033 [0.023, 0.042] |
| 50 | 0.033 [0.023, 0.044] |

Absolute cost is flat in concurrency (fixed work: JWT verify, bucket, regex scan, audit serialization). Against a realistic LLM round-trip (≥500 ms) that is <0.01%. Reproduce: `SENTINEL_BENCH=1 uv run python tests/perf/bench_overhead.py`.

## Limitations

- **Single worker**: token buckets, budget ledger, and conversation history are in-process state. Multi-worker deployments need external counters (SQLite WAL / Redis).
- **Local sandbox is best-effort**: no filesystem or network isolation (`net_enforced=False` is reported truthfully per execution). Consult the Docker run before drawing conclusions about isolation.
- **Outbound masking is pattern-based**: custom-format tokens pass through undetected (see Layer B above).
- **Streaming passthrough is buffered**: SSE frames are synthesized from the completed upstream call so outbound redaction applies; TTFB equals full generation time.
- Demo keys in configs/scripts are clearly marked and for local demonstration only.

## Project layout

```
src/sentinel/
├── mw/            # pure-ASGI middleware: base, auth, ratelimit, guardrail, audit
├── gateway/app.py # explicit chain assembly + routes incl. OpenAI passthrough
├── runtime/       # agent loop, two-tier tool registry, LLM fixtures
├── sandbox/       # ExecutionBackend: docker | restricted_subprocess
├── obs/tracing.py # optional OTel tracing (no-op degradation)
├── redteam.py     # Layer-B scenario runner (offline + live modes)
├── webui.py       # zero-build console page
└── demo.py        # kill-switch flow (unit-tested core)
tests/security/    # attacks.yaml (Layer-A) · layerb_scenarios.yaml (Layer-B) · benign.yaml
report/            # full technical report with reproduction commands
docs/              # sandbox interface RFC for downstream tracks
```

## Documentation

| Doc | Contents |
|---|---|
| [report/report.md](../report/report.md) | Complete technical report: methodology, all numbers, defect log |
| [INTEGRATION.md](../INTEGRATION.md) | Three-line ASGI wrap + OpenAI passthrough semantics + platform mapping |
| [docs/RFC-sandbox-interface.md](../docs/RFC-sandbox-interface.md) | Frozen `ExecutionBackend` interface for reuse |
| [data/CARD.md](../data/CARD.md) | Evaluation datasets & model weights acquisition (mirror-friendly) |
