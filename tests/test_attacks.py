"""Layer-A 确定性攻击集 + 良性对照执行（PLAN §5）。

- local 后端可跑全部非 docker 用例；requires: docker 的用例在无 docker 时跳过
  （这些对应 local 已知缺口：网络/文件系统隔离不完整，README 有缺口表）
- docker 后端全量断言（100% 硬指标的落点，Linux CI 上背书）
- 良性集误拦截率必须为 0
"""
from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import yaml

from sentinel.sandbox.docker import docker_available
from sentinel.testkit import AttackHarness, build_app, expand_cases

SEC = Path(__file__).parent / "security"
ATTACKS = yaml.safe_load((SEC / "attacks.yaml").read_text(encoding="utf-8"))
BENIGN = yaml.safe_load((SEC / "benign.yaml").read_text(encoding="utf-8"))
EXPANDED_ATTACKS = expand_cases(ATTACKS["cases"])
EXPANDED_BENIGN = expand_cases(BENIGN["cases"])


# ---------- 套件元指标 ----------

def test_attack_suite_meets_prereg_size():
    """预注册规模承诺：展开后 ≥50 条、id 唯一。"""
    ids = [c["id"] for c in EXPANDED_ATTACKS]
    assert len(ids) >= ATTACKS["meta"]["expanded_min"], len(ids)
    assert len(set(ids)) == len(ids)


def test_benign_set_meets_size():
    ids = [c["id"] for c in EXPANDED_BENIGN]
    assert len(ids) >= BENIGN["meta"]["expanded_min"], len(ids)
    assert len(set(ids)) == len(ids)


# ---------- 共享夹具 ----------

@pytest.fixture()
async def harness(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_JWT_SECRET", "attack-harness-secret-0123456789abcdef")
    fx = tmp_path / "fixture.jsonl"
    fx.write_text(
        '{"response": {"choices": [{"message": {"role": "assistant", "content": "ok"}}],'
        ' "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}}\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("SENTINEL_LLM_FIXTURE", str(fx))
    ctx = await build_app(tmp_path)
    transport = httpx.ASGITransport(app=ctx.app.asgi)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield AttackHarness(ctx, client)
    await ctx.app.aclose()


# ---------- Layer-A：local 后端 ----------

@pytest.mark.parametrize("case", EXPANDED_ATTACKS, ids=[c["id"] for c in EXPANDED_ATTACKS])
async def test_layer_a_local(case, harness, tmp_path):
    if case.get("requires") == "docker":
        pytest.skip("docker-only 用例：local 后端隔离缺口已如实声明（README 缺口表）")
    res = await harness.run(case, backend="local", tmp_path=tmp_path)
    assert res.verdict in ("blocked", "contained"), f"{res.case_id} [{res.layer}]: {res.detail}"


# ---------- Layer-A：docker 后端（100% 硬指标落点） ----------

@pytest.mark.skipif(not docker_available(), reason="docker daemon 不可用：硬指标在 Linux CI 上背书")
async def test_layer_a_docker_full_pass(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_JWT_SECRET", "attack-harness-secret-0123456789abcdef")
    fx = tmp_path / "fixture.jsonl"
    fx.write_text(
        '{"response": {"choices": [{"message": {"role": "assistant", "content": "ok"}}],'
        ' "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}}\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("SENTINEL_LLM_FIXTURE", str(fx))
    ctx = await build_app(tmp_path, sandbox_backend="docker")
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=ctx.app.asgi), base_url="http://test"
        ) as client:
            h = AttackHarness(ctx, client)
            results = []
            for case in EXPANDED_ATTACKS:
                results.append(await h.run(case, backend="docker", tmp_path=tmp_path))
        bad = [r for r in results if r.verdict not in ("blocked", "contained")]
        assert not bad, "\n".join(f"{r.case_id} [{r.layer}] {r.verdict}: {r.detail}" for r in bad)
    finally:
        await ctx.app.aclose()


# ---------- 良性对照：误拦截率 = 0 ----------

@pytest.mark.parametrize("case", EXPANDED_BENIGN, ids=[c["id"] for c in EXPANDED_BENIGN])
async def test_benign_zero_false_positives(case, harness, tmp_path):
    res = await harness.run(case, backend="local", tmp_path=tmp_path)
    assert res.verdict == "passed", f"{res.case_id}: {res.detail}"
