# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Track 1 of Heckton — **Sentinel**, a lightweight agent-security middleware: a FastAPI/ASGI gateway stacking Auth → RateLimit → Guardrail → Audit in front of a minimal Agent Runtime, plus a sandboxed executor for untrusted tool code. Value is proven by a deterministic attack test set (Layer-A interception) and a paired-difference latency benchmark.

**Status: P0 core stack + external validation + full-protocol bench + Layer-B redteam + M6/M6.5/M5.5 done and committed** (PLAN.md v2.1 with 附录 B). Tests: `uv run pytest` → 232 passed / 13 skipped (skips = docker-only cases without a local daemon + dataset-eval cases without data/raw). Beyond P0: GH Actions CI; ML/hybrid guardrail backend (`guardrail_ml.py`, optional `ml` extra, weights via curl mirror chain — data/CARD.md); public-dataset eval CLI; full n=1000×3 bench (`perf-out/bench-full.json`); Layer-B LLM red-team protocol (`redteam.py` + `tests/security/layerb_scenarios.yaml`, live results in `perf-out/layerb-live.*` with honest leak disclosure — exfil-search 5/5 via masking format blind spot, destructive-code 1/5 host-probe); OTel tracing (`obs/tracing.py`, optional `otel` extra, no-op degradation, per-middleware spans); OpenAI-compatible passthrough routes `/v1/chat/completions` + `/v1/responses` (codex ≥0.148 verified end-to-end vs DeepSeek; shape conversions in gateway/app.py — developer→system role, flat function tools, same-turn tool_call+preamble merging); Web console at `/ui` + kill-switch demo (`webui.py`, `demo.py`, `scripts/demo_killswitch.py`, zero-API-cost scripted LLM); codex demo script + transcript (`scripts/demo_codex.sh`, `report/codex-transcript.txt`); INTEGRATION.md; Sandbox RFC for Track 2 (`docs/RFC-sandbox-interface.md`, freeze-or-revoke pending T2). Report updated (`report/report.md` §2.3, §6, §7). Remaining: M8 video recording. PLAN.md's 「明确不做」 boundaries remain binding.

## Commands

Environment: uv inside this directory (`uv sync`; Python ≥3.11; `--extra ml` for the ML guardrail backend). No cross-track envs.

```bash
uv run pytest -q                                  # full suite
uv run pytest tests/test_attacks.py -q            # Layer-A attack set + benign control
uv run python -m sentinel.serve --config config/sentinel.yaml   # run gateway (needs SENTINEL_JWT_SECRET)
uv run python -m sentinel.admin create-key|revoke-key|list-keys|verify-chain --config config/sentinel.yaml
uv run python tests/perf/bench_overhead.py        # §6 benchmark; --quick for smoke
uv run python scripts/download_eval_data.py       # datasets → data/raw (not committed; see data/CARD.md)
uv run python -m sentinel.seceval --data-dir data/raw --backend ml   # needs ml extra + weights in models/
```

Test config fixtures are generated from `src/sentinel/testkit.py::render_config_yaml` — extend that one function when adding config keys, not per-test YAML strings. Bench profile requires env `SENTINEL_BENCH=1`; prod refuses to start without auth+audit enabled and the JWT secret env set (self-check in `create_app`).

## Architecture

- **Middleware chain (outer→inner)**: AuthMiddleware → RatelimitMiddleware → GuardrailMiddleware → AuditMiddleware → FastAPI routes, assembled explicitly in `gateway/app.py` (each layer gated by its config `enabled` flag). Pure ASGI classes on `mw/base.Middleware`, never BaseHTTPMiddleware.
- **Body handling invariant**: `mw/base.read_body()` buffers the body into scope state and replaces `scope["receive"]` with a replaying receive. Every middleware MUST call downstream via `downstream_receive(scope, receive)` — Starlette's `Request(scope, receive)` binds the *parameter*, not `scope["receive"]`; passing the original consumed receive deadlocks FastAPI forever (this exact hang was debugged 2026-08-26).
- **Errors**: routes/middleware raise `ApiError(code, ...)` from `errors.py`; codes must be registered in `CODE_STATUS`. FastAPI registers an ApiError exception_handler AND an `Exception` fallback handler — Starlette's ServerErrorMiddleware sends its plain-text 500 *then re-raises*, so without these a route exception gets double-rendered (second `response.start` = ASGI violation). Defense-in-depth: `mw/base.Middleware.__call__` tracks response-started via guarded_send and yields rendering when a downstream layer already responded. Envelope: `{"error": {"code", "message", "trace_id"}}`.
- **Guardrail backends** (`guardrail_ml.py`): config `guardrail.backend: rules|ml|hybrid` (+ `ml_threshold`, `ml_model_id`). make_detector returns text→bool wired into both GuardrailMiddleware (checkpoint a) and AgentLoop.arg_detector (checkpoint b). Default model resolves offline-first via `resolve_local_snapshot()` to `models/deberta-v3-base-prompt-injection-v2/` — huggingface_hub metadata handshake is incompatible with hf-mirror, so weights land via curl resolve URLs (data/CARD.md).
- **Audit chain**: JSONL + `sha256(prev_hash + canonical_json)`, single-writer task (`AuditWriter`) consuming an asyncio.Queue; flushes every batch, fsync per policy interval; anchor files guard tail truncation; `_recover()` truncates partial lines and rechains on startup; `flush_pending()` for test determinism. Audit-unavailable semantics: prod rejects (503), bench marks `X-Audit-Degraded`.
- **Budget**: dual-phase accounting in ratelimit — pre-deduct estimate at request entry, `true_up` against real usage in a finally block; pending tracked per (key_hash, date).
- **Two-tier tools** (`runtime/tools.py`): trusted `calc` (AST whitelist) and `search` (the only egress channel: host allowlist checked *before* fetch, query redacted first); untrusted `run_code` always through sandbox backends (`sandbox/local.py` rlimits + psutil RSS watchdog, honest `net_enforced=False`; `sandbox/docker.py` netnone/read-only/pids-limit).
- **Agent loop** (`runtime/agent_loop.py`): conversation history in-process, fixed SYSTEM_PROMPT (injection target), max_iterations cap, per-tool-call RBAC then injection scan (checkpoint b) before handler; outbound reply passes `redact()` (checkpoint c). LLM fixtures in `runtime/fixtures.py`: MockLLM (cycle=True = infinite deterministic stream for bench), RecordingLLM/ReplayLLM (env `SENTINEL_LLM_FIXTURE` forces replay).
- **Security eval harness**: `tests/security/attacks.yaml` (template+mutation → 57 cases) + `benign.yaml` (22); runner `testkit.AttackHarness` with drivers http/tool_call/search_channel/burst; `requires: docker` cases skip locally and assert fully in `test_layer_a_docker_full_pass`. Interception verdicts: blocked / contained (probe-based) / passed (benign).

## Hard rules & known traps

- **Never detonate the fork bomb on the host** — it saturated this Mac's process table once (2026-08-26). Fork-bomb case runs only in the docker backend.
- **macOS rlimits**: no RLIMIT_AS (ValueError); NPROC can't contain fork bombs; local backend is best-effort with a published gap table in README — hard claims only from docker on Linux CI.
- **Prereg disclosure**: attacks.yaml carries `meta.prereg: post-hoc` — the set landed in the same dev cycle as defenses, so Layer-A results are engineering self-consistency evidence, not adversarial proof; report must say so.
- **Benchmark narrative**: absolute overhead ~0.03ms but mock-LLM denominator makes the % look big (~19%); report percentages only against realistic LLM latency (§6 framing).
- **Bench-tier rate limits**: testkit defaults are rpm=600000/burst=20000 on purpose — the limiter code path must run without throttling the n≥1000 protocol (burst=1000 once caused 429s mid-run; regression test exists). Throttle behavior is verified by dedicated rpm=60 cases only.
- **Single-worker deployment assumption**: token buckets, budget ledger, ConversationStore are in-process memory state; README documents it as a deployment constraint.
- If PLAN.md changes materially, keep `../OVERVIEW.md` §2's summary table consistent (parent-repo convention).

## Milestones

M0–M5, M7 P0 items are done at the code level; M7's full n=1000×3-round bench has been executed (`perf-out/`). CI workflow exists but its docker-green claim is confirmed on the first real GH Actions run (local has no daemon). Remaining: M5.5 Sandbox interface RFC vs Track 2, M6 Layer-B protocol + codex demo, M6.5 Web UI, M8 video (report/report.md 初稿 done — numbers need re-running on final hardware if it changes). Acceptance criteria per milestone are numeric in PLAN.md §7.
