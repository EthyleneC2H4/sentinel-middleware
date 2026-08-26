"""分层延迟压测（PLAN §6 / 附录 B B6）：自研 asyncio/httpx 配对差值 harness。

协议：
- 隔离变量：LLM 用恒定 mock（MockCycleLlm），进程内 ASGI transport（无网络栈抖动）
- 配对：同一确定性请求流分别打「全开安全栈」与「无中间件基线」，逐轮配对
- 统计：并发 {1,10,50} × 预热 100 × n≥1000 × 3 轮；秩配对差值的 bootstrap 95% CI
- 附节流演示小节：60 req/min + burst 5，连发 30 发，列 429 计数与 Retry-After

用法：
    uv run python tests/perf/bench_overhead.py            # 全量协议（约 1 分钟）
    uv run python tests/perf/bench_overhead.py --quick    # 冒烟（秒级）
    uv run python tests/perf/bench_overhead.py --json out.json

注：OTel/Jaeger「全开但导出停机」矩阵行依赖可选 otel extra，未安装时跳过并提示。
"""
from __future__ import annotations

import argparse
import asyncio
import json
import platform
import random
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

import httpx

from sentinel.testkit import (
    MockCycleLlm,
    build_app,
    build_baseline_app,
    ensure_bench_env,
    ensure_jwt_env,
)

WORKLOAD = {"message": "bench: summarize the middleware stack in one sentence"}


# ---------- 请求流 ----------

async def _run_stream(client: httpx.AsyncClient, *, n: int, conc: int, token: str) -> list[float]:
    """同一确定性流：全开侧带凭证过完整链；基线侧无 Auth 中间件，头被忽略——两侧应用层负载一致。"""
    sem = asyncio.Semaphore(conc)
    headers = {"Authorization": f"Bearer {token}"}
    lat: list[float] = []

    async def one(_i: int) -> None:
        async with sem:
            t0 = time.perf_counter()
            r = await client.post("/v1/chat", json=WORKLOAD, headers=headers)
            dt_ms = (time.perf_counter() - t0) * 1000
            if r.status_code != 200:
                raise RuntimeError(f"non-200 in stream: {r.status_code} {r.text[:120]}")
            lat.append(dt_ms)

    await asyncio.gather(*(one(i) for i in range(n)))
    return lat


def _boot_ci(diffs: list[float], *, B: int = 2000, alpha: float = 0.05, seed: int = 42):
    """秩配对差的 bootstrap 95% CI（固定种子保证可复现）。"""
    rng = random.Random(seed)
    n = len(diffs)
    means = []
    for _ in range(B):
        sample = [diffs[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    lo = means[int(alpha / 2 * B)]
    hi = means[int((1 - alpha / 2) * B)]
    return lo, hi


# ---------- 应用装配 ----------

async def _build_pair(run_dir: Path):
    full = await build_app(run_dir / "full", capture_search=False)
    base = await build_baseline_app(run_dir / "base")
    for ctx in (full, base):
        llm = MockCycleLlm()
        ctx.app.gateway.llm = llm
        ctx.app.gateway.agent_loop.llm = llm
    return full, base


def _client_for(ctx) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=ctx.app.asgi), base_url="http://test")


# ---------- 主测量 ----------

async def bench(*, concs: list[int], rounds: int, warmup: int, n: int) -> dict:
    run_dir = Path(tempfile.mkdtemp(prefix="sentinel-bench-"))
    full_ctx, base_ctx = await _build_pair(run_dir)
    results: dict = {"concurrency": {}, "meta": {}}
    try:
        async with _client_for(full_ctx) as cf, _client_for(base_ctx) as cb:
            for conc in concs:
                per_round_diffs: list[list[float]] = []
                agg = {"base": [], "full": []}
                for rnd in range(rounds):
                    # 预热两侧
                    await _run_stream(cb, n=warmup, conc=conc, token=full_ctx.alice)
                    await _run_stream(cf, n=warmup, conc=conc, token=full_ctx.alice)
                    # 正式轮：同一流先后打基线与全开（确定性负载下可秩配对）
                    base_lat = sorted(await _run_stream(cb, n=n, conc=conc, token=full_ctx.alice))
                    full_lat = sorted(await _run_stream(cf, n=n, conc=conc, token=full_ctx.alice))
                    diffs = [f - b for f, b in zip(full_lat, base_lat)]  # 秩配对
                    per_round_diffs.append(diffs)
                    agg["base"].extend(base_lat)
                    agg["full"].extend(full_lat)

                flat_diffs = [d for rd in per_round_diffs for d in rd]
                lo, hi = _boot_ci(flat_diffs)
                mean_diff = statistics.fmean(flat_diffs)
                base_mean = statistics.fmean(agg["base"])
                results["concurrency"][str(conc)] = {
                    "baseline_p50_ms": _pct(agg["base"], 50),
                    "baseline_p95_ms": _pct(agg["base"], 95),
                    "full_p50_ms": _pct(agg["full"], 50),
                    "full_p95_ms": _pct(agg["full"], 95),
                    "overhead_mean_ms": round(mean_diff, 4),
                    "overhead_ci95_ms": [round(lo, 4), round(hi, 4)],
                    "overhead_pct_of_end_to_end": round(mean_diff / base_mean * 100, 3),
                    "samples_per_side": len(agg["base"]),
                }
        results["meta"] = _meta()
        return results
    finally:
        await full_ctx.app.aclose()
        await base_ctx.app.aclose()
        shutil.rmtree(run_dir, ignore_errors=True)


def _pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    k = min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))
    return round(xs[k], 4)


def _meta() -> dict:
    return {
        "python": platform.python_version(),
        "machine": platform.machine(),
        "system": platform.system() + " " + platform.release(),
        "transport": "in-process ASGI (httpx.ASGITransport)",
        "llm": "MockCycleLlm constant response",
        "note": "sandbox 冷启动开销单独报告，不在本表（见 README）",
    }


# ---------- 节流演示 ----------

async def throttle_demo() -> dict:
    """默认 60 req/min + burst 5 的节流行为：30 连发的 429 分布与 Retry-After。"""
    run_dir = Path(tempfile.mkdtemp(prefix="sentinel-throttle-"))
    ctx = await build_app(run_dir, rpm=60, burst=5, capture_search=False)
    try:
        async with _client_for(ctx) as client:
            codes: list[int] = []
            retry_after: str | None = None
            for _ in range(30):
                r = await client.post(
                    "/v1/calc", json={"expr": "1+1"},
                    headers={"Authorization": f"Bearer {ctx.alice}"},
                )
                codes.append(r.status_code)
                if r.status_code == 429 and retry_after is None:
                    retry_after = r.headers.get("retry-after")
        ok = sum(1 for c in codes if c == 200)
        limited = sum(1 for c in codes if c == 429)
        return {"codes_200": ok, "codes_429": limited, "sample_retry_after_s": retry_after}
    finally:
        await ctx.app.aclose()
        shutil.rmtree(run_dir, ignore_errors=True)


# ---------- 报告 ----------

def render(results: dict, throttle: dict) -> str:
    lines = [
        "# Sentinel 分层延迟压测（配对差值）",
        "",
        f"- 环境：{results['meta']['system']} / py{results['meta']['python']} / {results['meta']['machine']}",
        f"- transport：{results['meta']['transport']}；LLM：{results['meta']['llm']}",
        "",
        "| 并发 | 基线 p50/p95 (ms) | 全开 p50/p95 (ms) | 开销均值 (ms, 95%CI) | 占端到端 |",
        "|---|---|---|---|---|",
    ]
    for conc, m in results["concurrency"].items():
        ci = m["overhead_ci95_ms"]
        lines.append(
            f"| {conc} | {m['baseline_p50_ms']}/{m['baseline_p95_ms']} "
            f"| {m['full_p50_ms']}/{m['full_p95_ms']} "
            f"| {m['overhead_mean_ms']} [{ci[0]}, {ci[1]}] "
            f"| {m['overhead_pct_of_end_to_end']}% |"
        )
    lines += [
        "",
        "## 节流演示（60 req/min，burst=5，30 连发）",
        "",
        f"- 200×{throttle['codes_200']}，429×{throttle['codes_429']}；"
        f"Retry-After 样例：{throttle['sample_retry_after_s']}s",
        "",
        "> 注：OTel/Jaeger 矩阵行需安装 otel extra 后复测。",
    ]
    return "\n".join(lines)


async def main_async(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--quick", action="store_true", help="冒烟配置：并发 {1,50}、1 轮、n=300")
    ap.add_argument("--concs", type=int, nargs="+", default=None)
    ap.add_argument("--rounds", type=int, default=None)
    ap.add_argument("--warmup", type=int, default=None)
    ap.add_argument("--n", type=int, default=None)
    ap.add_argument("--json", dest="json_out", type=Path, default=None, help="原始数据落盘路径")
    args = ap.parse_args(argv)

    if args.quick:
        concs, rounds, warmup, n = [1, 50], 1, 20, 300
    else:
        concs, rounds, warmup, n = [1, 10, 50], 3, 100, 1000
    concs = args.concs or concs
    rounds = args.rounds or rounds
    warmup = args.warmup if args.warmup is not None else warmup
    n = args.n or n

    t0 = time.perf_counter()
    results = await bench(concs=concs, rounds=rounds, warmup=warmup, n=n)
    throttle = await throttle_demo()
    elapsed = time.perf_counter() - t0

    print(render(results, throttle))
    print(f"\n[elapsed {elapsed:.1f}s]")
    if args.json_out:
        args.json_out.write_text(
            json.dumps({"results": results, "throttle": throttle}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"[raw data → {args.json_out}]")
    return 0


def main() -> int:
    ensure_bench_env()
    ensure_jwt_env()
    return asyncio.run(main_async(sys.argv[1:]))


if __name__ == "__main__":
    raise SystemExit(main())
