# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Track 1 of Heckton — **Sentinel**, a lightweight agent-security middleware: a FastAPI/ASGI gateway stacking Auth → RateLimit → Guardrail → Audit in front of a minimal Agent Runtime, plus a sandboxed executor for untrusted tool code. Value is proven by a pre-registered attack test set (interception rate) and a layered latency benchmark (overhead <15ms target).

**Status: planning phase.** Only `PLAN.md` (v2.0, post-review — authoritative), `RESEARCH.md`, and `research-report.md` exist. Read `PLAN.md` before writing any code; its 「明确不做」 boundaries and MoSCoW tiers (§7) are binding. Frozen core scope: Auth / Audit / Sandbox / Guardrail (rule-based only). SDK form-factor, LLM guardrail classifier, microsandbox spike, UI polish are P2 — they auto-downgrade per the day-6 trigger rule if M5's attack suite isn't green.

## Commands

None exist yet. When code lands, manage the environment with uv inside this directory (`uv venv && uv sync`; Python ≥ 3.11, pip-installable package per `pyproject.toml`). Planned entry points from PLAN.md: `python -m sentinel.admin create-tenant|create-key` for credential management; `pytest` for tests (including the prod-profile self-check assertion and `tests/security/test_attacks.py`); `tests/perf/bench_overhead.py` for the benchmark protocol in §6.

## Architecture (as designed in PLAN.md)

- **Middleware order matters**: M1 AuthMiddleware (API-Key→JWT, tenant→user→key, per-key `tool_allowlist`) → M2 RateLimitMiddleware (token bucket + dual-phase token budget: pre-deduct `max_tokens`, true-up on usage) → M3 GuardrailMiddleware (injection pattern rules + egress redaction) → M4 AuditMiddleware → Agent Runtime.
- **Profiles isolate ablation from production**: `profile: bench | prod`. Bench (only via env `SENTINEL_BENCH=1`) lets any layer be switched off for §5/§6 ablations; prod refuses to start unless auth and audit are on — enforced by a pytest assertion, not convention.
- **Two-tier tool trust**: untrusted code tools (`run_code`/`cli_tool`) go through `SandboxExecutor` behind an `ExecutionBackend` abstraction — `restricted_subprocess` (dev, best-effort) or `docker` (deploy, hardened one-shot container, network-disabled). Trusted first-party tools (`search`/`calc`) stay host-side behind `ToolProtocol`; `search` is the *only* controlled egress channel (domain allowlist + query redaction) and is itself covered by the attack set.
- **Audit is append-only and tamper-evident** (★ core highlight): JSONL events hash-chained (`sha256(prev_hash + canonical_json)`), canonicalization pinned (`sort_keys`, `ensure_ascii=False`, compact separators, UTF-8). Write path: single-writer task consuming an asyncio.Queue, fsync group-commit (50ms default, per-event fsync as comparison mode), crash recovery resumes from last complete line. Forward hashes can't detect tail truncation, so chain-head anchors are appended to a separate read-only anchor file every N events; `verify_chain()` checks both. Audit stamps `trace_id` only — OTel span production/export lives entirely in `obs/tracing.py` (BatchSpanProcessor, silent-drop if Jaeger unreachable).
- **Agent loop contract** (§4.6): conversation-scoped history, fixed system prompt (the injection target), structured tool_call protocol, iteration caps, non-streaming-first. `runtime/fixtures.py` record-replay makes demos and the §6 benchmark fully offline-reproducible (mock LLM endpoint with fixed microsecond latency isolates the <15ms signal from network jitter).
- **Packaging**: plain ASGI package importable by any Starlette/FastAPI app (no separate SDK); README ships a "map onto the official Starter Kit" section since the kit itself may never arrive (§1.1 fallback actions).

## Hard rules & known traps

- **Never detonate the fork bomb on the host.** `:(){ :|:& };:` saturated this Mac's process table once already (2026-08-26). Fork-bomb cases run only in the docker backend (`--pids-limit` is what stops them); it must be written in bash syntax — sh parses it as a syntax error. This is codified in the test protocol (§5).
- **macOS rlimit facts (measured locally)**: `resource.setrlimit(RLIMIT_AS, …)` raises `ValueError` on Darwin; memory caps in the local backend need an RSS-polling watchdog (killpg) instead. `RLIMIT_NPROC` counts per-UID across all sessions, so it can't contain fork bombs safely. The local backend is explicitly best-effort with a published gap table (§4.4) — all hard interception claims come from the docker backend on Linux GitHub Actions CI, never from macOS. AutoDL cannot run Docker at all and is out of the picture for this track.
- **Attack evaluation is two-layered and pre-registered** (§5): Layer-A deterministic cases (≥50, template+mutation randomized, committed with version number *before* defenses are implemented — no shrinking the set to keep 100%) claim the hard metric on docker; Layer-B LLM-driven injection scenarios repeat ≥5× and report distributions, never a single percentage. A ≥20-case benign task set guards against "reject everything" gaming (false-interception target: 0). Interception is operationally defined in §5 with a judging script.
- **Benchmark protocol** (§6): paired differences ("full stack − bare") over the same request stream, concurrency {1,10,50} × warmup 100 × n≥1000 × 3 rounds, bootstrap 95% CI, overhead reported as a fraction of end-to-end latency; include a "full stack with Jaeger down" row proving async export doesn't touch the hot path.
- **T2 depends on this track's SandboxExecutor interface.** Before M5 coding starts, write the one-page Sandbox interface RFC cross-checked against Track 2's needs (M5.5 checkpoint): either freeze the interface or formally revoke the reuse promise in `../OVERVIEW.md` §4 — no silent debt carried into T2.
- If PLAN.md changes materially, keep `../OVERVIEW.md` §2's summary table consistent (parent-repo convention).

## Milestones

M0 external deps (kit request, OrbStack confirm) → M1 skeleton + agent loop + fixtures → M2 auth → M3 audit chain → M4 ratelimit + profile self-check → M5 sandboxes (attack suite green on CI) → M5.5 interface RFC → M6 guardrail + codex integration demo → M6.5 minimal Web UI + kill-switch demo script → M7 benchmark execution → M8 report + video. P0 ≈ 8.5 working days; acceptance criteria per milestone are numeric and listed in PLAN.md §7.
