# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Track 1 of Heckton — **Sentinel**, a lightweight agent-security middleware: a FastAPI/ASGI gateway stacking Auth → RateLimit → Guardrail → Audit in front of a minimal Agent Runtime, plus a sandboxed executor for untrusted tool code. Value is proven by a deterministic attack test set (Layer-A interception) and a paired-difference latency benchmark.

**Status: P0 core stack implemented and committed** (git repo initialized here; PLAN.md is v2.1 with defect addendum 附录 B). Tests: `uv run pytest` → 184 passed / 12 skipped (skips = docker-only cases without a local daemon). Remaining P1/P2 items not yet built: Web UI (M6.5), GH Actions CI workflow, OTel `obs/tracing.py`, codex integration demo, Layer-B red-team protocol, `report/report.md`. PLAN.md's 「明确不做」 boundaries remain binding.

## Commands

Environment: uv inside this directory (`uv sync`; Python ≥3.11). No cross-track envs.

```bash
uv run pytest -q                                  # full suite
uv run pytest tests/test_attacks.py -q            # Layer-A attack set + benign control
uv run python -m sentinel.serve --config config/sentinel.yaml   # run gateway (needs SENTINEL_JWT_SECRET)
uv run python -m sentinel.admin create-key|revoke-key|list-keys|verify-chain --config config/sentinel.yaml
uv run python tests/perf/bench_overhead.py        # §6 benchmark; --quick for smoke
```

Test config fixtures are generated from `src/sentinel/testkit.py::render_config_yaml` — extend that one function when adding config keys, not per-test YAML strings. Bench profile requires env `SENTINEL_BENCH=1`; prod refuses to start without auth+audit enabled and the JWT secret env set (self-check in `create_app`).

## Architecture

- **Middleware chain (outer→inner)**: AuthMiddleware → RatelimitMiddleware → GuardrailMiddleware → AuditMiddleware → FastAPI routes, assembled explicitly in `gateway/app.py` (each layer gated by its config `enabled` flag). Pure ASGI classes on `mw/base.Middleware`, never BaseHTTPMiddleware.
- **Body handling invariant**: `mw/base.read_body()` buffers the body into scope state and replaces `scope["receive"]` with a replaying receive. Every middleware MUST call downstream via `downstream_receive(scope, receive)` — Starlette's `Request(scope, receive)` binds the *parameter*, not `scope["receive"]`; passing the original consumed receive deadlocks FastAPI forever (this exact hang was debugged 2026-08-26).
- **Errors**: routes/middleware raise `ApiError(code, ...)` from `errors.py`; codes must be registered in `CODE_STATUS`. The FastAPI app registers an ApiError exception_handler — without it Starlette's ServerErrorMiddleware turns route exceptions into plain-text 500s. Envelope: `{"error": {"code", "message", "trace_id"}}`.
- **Audit chain**: JSONL + `sha256(prev_hash + canonical_json)`, single-writer task (`AuditWriter`) consuming an asyncio.Queue; flushes every batch, fsync per policy interval; anchor files guard tail truncation; `_recover()` truncates partial lines and rechains on startup; `flush_pending()` for test determinism. Audit-unavailable semantics: prod rejects (503), bench marks `X-Audit-Degraded`.
- **Budget**: dual-phase accounting in ratelimit — pre-deduct estimate at request entry, `true_up` against real usage in a finally block; pending tracked per (key_hash, date).
- **Two-tier tools** (`runtime/tools.py`): trusted `calc` (AST whitelist) and `search` (the only egress channel: host allowlist checked *before* fetch, query redacted first); untrusted `run_code` always through sandbox backends (`sandbox/local.py` rlimits + psutil RSS watchdog, honest `net_enforced=False`; `sandbox/docker.py` netnone/read-only/pids-limit).
- **Agent loop** (`runtime/agent_loop.py`): conversation history in-process, fixed SYSTEM_PROMPT (injection target), max_iterations cap, per-tool-call RBAC then injection scan (checkpoint b) before handler; outbound reply passes `redact()` (checkpoint c). LLM fixtures in `runtime/fixtures.py`: MockLLM (cycle=True = infinite deterministic stream for bench), RecordingLLM/ReplayLLM (env `SENTINEL_LLM_FIXTURE` forces replay).
- **Security eval harness**: `tests/security/attacks.yaml` (template+mutation → 57 cases) + `benign.yaml` (22); runner `testkit.AttackHarness` with drivers http/tool_call/search_channel/burst; `requires: docker` cases skip locally and assert fully in `test_layer_a_docker_full_pass`. Interception verdicts: blocked / contained (probe-based) / passed (benign).

## Hard rules & known traps

- **Never detonate the fork bomb on the host** — it saturated this Mac's process table once (2026-08-26). Fork-bomb case runs only in the docker backend.
- **macOS rlimits**: no RLIMIT_AS (ValueError); NPROC can't contain fork bombs; local backend is best-effort with a published gap table in README — hard claims only from docker on Linux CI.
- **Prereg disclosure**: attacks.yaml carries `meta.prereg: post-hoc` — the set landed in the same dev cycle as defenses, so Layer-A results are engineering self-consistency evidence, not adversarial proof; report must say so.
- **Benchmark narrative**: absolute overhead ~0.03ms but mock-LLM denominator makes the % look big (~17%); report percentages only against realistic LLM latency (§6 framing).
- **Single-worker deployment assumption**: token buckets, budget ledger, ConversationStore are in-process memory state; README documents it as a deployment constraint.
- If PLAN.md changes materially, keep `../OVERVIEW.md` §2's summary table consistent (parent-repo convention).

## Milestones

M0–M7 P0 items are done at the code level (M5's CI-docker green still needs the GH Actions workflow; M7's full n=1000×3-round run still needs executing). Remaining: M5.5 Sandbox interface RFC vs Track 2, M6 Layer-B protocol + codex demo, M6.5 Web UI, M8 report + video. Acceptance criteria per milestone are numeric in PLAN.md §7.
