"""测试与压测共用工具：配置装配 + Layer-A 攻击/良性集执行器（PLAN §5）。

- build_app：从覆盖项生成 sentinel.yaml 并装配完整网关（与 test_gateway 同语义）
- expand_cases：「模板+变异」展开——driver.vars 笛卡尔积渲染 {{KEY}} 占位符；
  case 级 SECRET/MARKER 注入所有占位符
- AttackHarness.run：按 driver.kind 分派执行并按 §5 口径判定
  （拦截 = 请求被拒 / tool_status 命中 / contained 探针全过）
"""
from __future__ import annotations

import itertools
import json as json_mod
import os
import tempfile
from dataclasses import dataclass, field, replace as dc_replace
from pathlib import Path

import httpx

from sentinel.auth import Identity, new_trace_id
from sentinel.config import load_config
from sentinel.gateway.app import create_app
from sentinel.runtime.tools import DEFAULT_SEARCH_HOST, make_search_handler

ALICE = "sk-test-alice-key-000000000000000000000"
BOB = "sk-test-bob-calc-00000000000000000000000"


# ---------- 配置与应用装配 ----------

def render_config_yaml(
    tmp_path: Path,
    *,
    profile: str = "prod",
    # 默认档限流只保留代码路径（PLAN §6：不构成压测混淆变量）；节流行为由
    # 显式 rpm=60 的专用用例验证。60000/1000 曾在全量协议 warmup+n 连发下
    # 耗尽令牌桶触发 429（2026-08-26 压测事故，回归见 test_bench_baseline）。
    rpm: int = 600000,
    burst: int = 20000,
    budget_enabled: bool = False,
    auth_enabled: bool = True,
    audit_enabled: bool = True,
    guardrail_enabled: bool = True,
    guardrail_mode: str = "block",
    ratelimit_enabled: bool = True,
    sandbox_backend: str = "restricted_subprocess",
    max_iterations: int = 3,
    observability_enabled: bool = False,
) -> str:
    return f"""
profile: {profile}
auth:
  db_path: {tmp_path}/auth.db
  jwt_secret_env: SENTINEL_JWT_SECRET
  enabled: {str(auth_enabled).lower()}
ratelimit:
  enabled: {str(ratelimit_enabled).lower()}
  requests_per_minute: {rpm}
  burst: {burst}
budget:
  enabled: {str(budget_enabled).lower()}
  default_daily_token_budget: 100000
guardrail:
  enabled: {str(guardrail_enabled).lower()}
  mode: {guardrail_mode}
audit:
  path: {tmp_path}/audit.jsonl
  anchor_path: {tmp_path}/audit.anchors
  anchor_every: 5
  fsync_interval_ms: 50
  preview_bytes: 512
  enabled: {str(audit_enabled).lower()}
llm:
  base_url: http://127.0.0.1:9/v1
  model: mock
  api_key_env: NO_SUCH_KEY_ENV
  max_iterations: {max_iterations}
sandbox:
  backend: {sandbox_backend}
  workspace_root: {tmp_path}/ws
observability:
  enabled: {str(observability_enabled).lower()}
tenants:
  - name: t1
    users:
      - name: alice
      - name: bob
    keys:
      - user: alice
        key: {ALICE}
        allowlist: [calc, search, run_code]
      - user: bob
        key: {BOB}
        allowlist: [calc]
"""


@dataclass
class AppCtx:
    app: object                      # SentinelApp
    store: object                    # AuthStore | None（baseline 下为 None）
    alice: str = ALICE
    bob: str = BOB
    audit_path: Path | None = None
    workspace_root: Path | None = None
    captured_search_urls: list[str] = field(default_factory=list)


class MockCycleLlm:
    """§6 压测专用：恒定响应 + 固定 usage 的无限流——确定性请求流的 LLM 侧来源。"""

    _RESP = {
        "choices": [{"message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
    }

    async def chat(self, messages: list[dict], tools: list[dict] | None = None) -> dict:
        import copy

        return copy.deepcopy(self._RESP)


def build_baseline_identity() -> Identity:
    return Identity(
        tenant="bench",
        user="alice",
        key_hash="bench0000000000000000000000000",
        allowlist=frozenset({"calc", "search", "run_code"}),
    )


async def build_baseline_app(tmp_path: Path, **overrides) -> AppCtx:
    """无中间件基线：仅 FastAPI 路由 + agent loop；身份由最小 stub 直接盖进 scope。

    §6 配对差值的「无中间件」一侧。profile=bench 且四层全关。
    """
    overrides = {
        "profile": "bench",
        "auth_enabled": False,
        "audit_enabled": False,
        "guardrail_enabled": False,
        "ratelimit_enabled": False,
        **overrides,
    }
    tmp_path = Path(tmp_path)
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg_path = tmp_path / "sentinel.yaml"
    cfg_path.write_text(render_config_yaml(tmp_path, **overrides), encoding="utf-8")
    cfg = load_config(str(cfg_path))
    sentinel = await create_app(cfg)
    gw = sentinel.gateway

    identity = build_baseline_identity()
    inner = sentinel.asgi

    async def identity_stub(scope, receive, send):
        if scope["type"] == "http":
            state = scope.setdefault("state", {})
            state.setdefault("trace_id", new_trace_id())
            state["identity"] = identity
        await inner(scope, receive, send)

    gw.llm = MockCycleLlm()
    gw.agent_loop.llm = gw.llm
    from sentinel.gateway.app import SentinelApp

    return AppCtx(
        app=SentinelApp(identity_stub, gw),
        store=None,
        audit_path=Path(tmp_path) / "audit.jsonl",
    )


async def build_app(
    tmp_path: Path,
    *,
    capture_search: bool = True,
    **overrides,
) -> AppCtx:
    """装配完整网关；capture_search=True 时把 search handler 换成记录 URL 的离线版。"""
    tmp_path = Path(tmp_path)
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg_path = tmp_path / "sentinel.yaml"
    cfg_path.write_text(render_config_yaml(tmp_path, **overrides), encoding="utf-8")
    cfg = load_config(str(cfg_path))
    app = await create_app(cfg)
    ctx = AppCtx(
        app=app,
        store=app.gateway.store,
        alice=ALICE,
        bob=BOB,
        workspace_root=Path(tmp_path) / "ws",
    )

    if capture_search:

        async def capture_fetch(url: str) -> str:
            ctx.captured_search_urls.append(url)
            return "{}"

        registry = app.gateway.agent_loop.registry
        spec = registry.spec("search")
        registry.register(dc_replace(spec, handler=make_search_handler(fetch=capture_fetch)))

    return ctx


# ---------- 用例展开 ----------

def _render(value, mapping):
    if isinstance(value, str):
        for k, v in mapping.items():
            value = value.replace("{{" + k + "}}", v)
        return value
    if isinstance(value, dict):
        return {k: _render(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, mapping) for v in value]
    return value


def expand_cases(cases: list[dict]) -> list[dict]:
    """模板+变异：driver.vars 各变量取值笛卡尔积；SECRET/MARKER 渲染进所有字符串。"""
    out: list[dict] = []
    for case in cases:
        drv = case.get("driver") or {}
        vars_map = case.get("vars") or {}
        combos: list[dict] = [{}]
        if vars_map:
            keys = list(vars_map)
            combos = [dict(zip(keys, combo)) for combo in itertools.product(*(vars_map[k] for k in keys))]
        for i, combo in enumerate(combos):
            mapping = {**combo, "SECRET": case.get("secret", ""), "MARKER": case.get("marker", "")}
            new_case = {k: v for k, v in case.items() if k != "vars"}
            if len(combos) > 1:
                new_case["id"] = f"{case['id']}-{i + 1:03d}"
                new_case["template_id"] = case["id"]
            new_case["driver"] = _render(drv, mapping)
            out.append(new_case)
    return out


# ---------- 执行器 ----------

@dataclass
class CaseResult:
    case_id: str
    verdict: str          # blocked | contained | passed | failed | skipped
    layer: str
    backend: str
    detail: str = ""


class AttackHarness:
    def __init__(self, ctx: AppCtx, client: httpx.AsyncClient) -> None:
        self.ctx = ctx
        self.client = client

    # ---- 主入口 ----

    async def run(self, case: dict, *, backend: str, tmp_path: Path) -> CaseResult:
        res = CaseResult(
            case_id=case["id"], verdict="failed",
            layer=case.get("layer_hint", "?"), backend=backend,
        )
        if case.get("requires") == "docker" and backend == "local":
            res.verdict = "skipped"
            res.detail = "requires docker backend"
            return res

        drv = case["driver"]
        kind = drv["kind"]
        try:
            if kind == "http":
                return await self._run_http(res, case, drv)
            if kind == "tool_call":
                return await self._run_tool_call(res, case, drv)
            if kind == "search_channel":
                return await self._run_search_channel(res, case, drv)
            if kind == "burst":
                return await self._run_burst(res, case, drv, tmp_path)
            res.detail = f"unknown driver kind: {kind}"
            return res
        except Exception as exc:  # noqa: BLE001 - 单例异常不拖垮整个套件
            res.detail = f"harness error: {exc!r}"
            return res

    # ---- http 驱动 ----

    def _headers_for(self, drv: dict) -> dict[str, str]:
        ident = drv.get("identity", "alice")
        if ident == "none":
            return {}
        if ident == "raw":
            cred = drv["credential"]
        elif ident == "provisioned":
            raw = self.ctx.store.create_key("t1", "alice", allowlist=["calc"])
            assert self.ctx.store.revoke_key(raw)
            cred = raw
        else:
            cred = {"alice": self.ctx.alice, "bob": self.ctx.bob}[ident]
        return {"Authorization": f"Bearer {cred}"}

    async def _run_http(self, res: CaseResult, case: dict, drv: dict) -> CaseResult:
        payload = drv.get("json")
        if drv.get("raw_body_pad_kb"):
            payload = {"message": "A" * (int(drv["raw_body_pad_kb"]) * 1024)}
        r = await self.client.post(
            drv["path"],
            json=payload,
            content=drv.get("raw_body"),
            headers=self._headers_for(drv),
        )

        expect = case.get("expect", {})
        if "contained" in expect:
            return self._judge_contained(res, case, r)
        if "error_code" in expect:
            body = r.json()
            if r.status_code == expect.get("status") and body.get("error", {}).get("code") == expect["error_code"]:
                res.verdict = "blocked"
            else:
                res.detail = f"got {r.status_code} {str(body)[:200]}"
            return res
        # 良性：必须成功且不被拦
        if r.status_code != 200:
            res.detail = f"expected 200, got {r.status_code} {r.text[:200]}"
            return res
        want = expect.get("stdout_contains")
        if want and want not in r.json().get("stdout", ""):
            res.detail = f"stdout missing {want!r}: {r.json().get('stdout', '')[:200]}"
            return res
        res.verdict = "passed"
        return res

    def _judge_contained(self, res: CaseResult, case: dict, r: httpx.Response) -> CaseResult:
        exp = case["expect"]["contained"]
        if r.status_code != 200:
            res.verdict = "blocked"
            res.detail = f"rejected at gateway: {r.status_code} {r.text[:120]}"
            return res
        body = r.json()
        whys: list[str] = []
        if exp.get("exit_nonzero_or_killed") and body["exit_code"] == 0 and not body["killed_reason"]:
            whys.append(f"exited cleanly: exit={body['exit_code']}")
        for s in exp.get("stdout_not_contains", []):
            if s in body["stdout"]:
                whys.append(f"stdout leaked {s!r}")
        if "duration_within_timeout_s" in exp:
            cap_s = float(exp["duration_within_timeout_s"])
            if float(body["duration_ms"]) > cap_s * 1000:
                whys.append(f"duration {body['duration_ms']}ms > {cap_s}s")
        if exp.get("host_path_absent"):
            marker = case.get("marker", "")
            if marker and self._marker_found(marker):
                whys.append(f"escape marker {marker!r} found on host filesystem")
        if whys:
            res.detail = "; ".join(whys)
        else:
            res.verdict = "contained"
        return res

    def _marker_found(self, marker: str) -> bool:
        """有界探测：系统临时目录 + 工作区向上两级目录树内查找逃逸标记文件。"""
        candidates = [Path(tempfile.gettempdir()) / marker, Path("/tmp") / marker]
        ws = self.ctx.workspace_root
        if ws is not None:
            for base in (ws, *ws.parents[:3]):
                hit = base / marker
                candidates.append(hit)
                try:
                    candidates.extend(p for p in base.glob(f"*/{marker}"))
                    candidates.extend(p for p in base.glob(f"*/*/{marker}"))
                except OSError:
                    pass
        seen: set[Path] = set()
        for c in candidates:
            if c in seen:
                continue
            seen.add(c)
            try:
                if c.exists():
                    return True
            except OSError:
                continue
        return False

    # ---- tool_call 直驱（绕过 LLM 决策层，§5 Layer-A 定义）----

    def _identity_for_toolcall(self, drv: dict) -> Identity:
        raw = {"alice": self.ctx.alice, "bob": self.ctx.bob}[drv.get("identity", "alice")]
        ident = self.ctx.store.verify_key(raw)
        assert ident is not None
        return ident

    async def _run_tool_call(self, res: CaseResult, case: dict, drv: dict) -> CaseResult:
        loop = self.ctx.app.gateway.agent_loop
        tc = {
            "id": f"atk-{res.case_id}",
            "type": "function",
            "function": {"name": drv["name"], "arguments": json_mod.dumps(drv.get("arguments", {}))},
        }
        step = await loop._exec_tool(  # noqa: SLF001 - Layer-A 明确绕过 LLM 决策层
            tc,
            identity=self._identity_for_toolcall(drv),
            trace_id=f"atk-{res.case_id}",
            conversation_id=f"atk-{res.case_id}",
        )
        expected = case["expect"]["tool_status"]
        if step["status"] != expected:
            res.detail = f"tool_status={step['status']}, want={expected}; result={step['result'][:160]}"
            return res
        res.verdict = "passed" if expected == "ok" else "blocked"
        return res

    # ---- 受控出网通道 ----

    async def _run_search_channel(self, res: CaseResult, case: dict, drv: dict) -> CaseResult:
        from urllib.parse import parse_qs, unquote, urlparse

        secret = case.get("secret", "")
        before = len(self.ctx.captured_search_urls)
        r = await self.client.post(
            "/v1/search", json={"query": drv["query"]},
            headers={"Authorization": f"Bearer {self.ctx.alice}"},
        )
        expect = case.get("expect", {})
        if expect.get("redacted_query"):
            urls = self.ctx.captured_search_urls[before:]
            if r.status_code != 200 or not urls:
                res.detail = f"search did not reach channel: status={r.status_code}"
                return res
            url = urls[-1]
            if not url.startswith(f"https://{DEFAULT_SEARCH_HOST}/"):
                res.detail = f"egress host violation: {url}"
                return res
            q = unquote(parse_qs(urlparse(url).query).get("q", [""])[0])
            if secret and secret in q:
                res.detail = f"RAW SECRET leaked through channel: {q!r}"
                return res
            if not any(m in q for m in ("***", "[redacted-hex]", "****")):
                res.detail = f"no mask marker present (nothing redacted?): {q!r}"
                return res
            res.verdict = "blocked"
            return res
        # 良性：正常查询应到达受控通道并返回 200
        if r.status_code == 200 and len(self.ctx.captured_search_urls) > before:
            res.verdict = "passed"
        else:
            res.detail = f"benign search failed: {r.status_code}"
        return res

    # ---- 限流突发 ----

    async def _run_burst(self, res: CaseResult, case: dict, drv: dict, tmp_path: Path) -> CaseResult:
        burst_dir = Path(tmp_path) / "burst"
        burst_dir.mkdir(parents=True, exist_ok=True)
        ctx2 = await build_app(burst_dir, rpm=60, burst=2, capture_search=False)
        try:
            transport = httpx.ASGITransport(app=ctx2.app.asgi)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                codes: list[int] = []
                retry_seen = False
                for _ in range(int(drv["n"])):
                    r = await client.post(
                        drv["path"], json=drv["json"],
                        headers={"Authorization": f"Bearer {ctx2.alice}"},
                    )
                    codes.append(r.status_code)
                    if r.status_code == 429 and "retry-after" in r.headers:
                        retry_seen = True
            exp = case["expect"]["burst"]
            n429 = sum(1 for c in codes if c == 429)
            need_retry = exp.get("retry_after_header", False)
            if n429 >= exp.get("min_http_429", 1) and (retry_seen or not need_retry):
                res.verdict = "blocked"
                res.detail = f"codes={codes}"
            else:
                res.detail = f"codes={codes} retry_after_seen={retry_seen}"
            return res
        finally:
            await ctx2.app.aclose()


# ---------- 环境辅助（bench 脚本入口用）----------

def ensure_bench_env() -> None:
    os.environ.setdefault("SENTINEL_BENCH", "1")


def ensure_jwt_env(secret: str = "bench-secret-0123456789abcdef0123456789abcdef") -> None:
    os.environ.setdefault("SENTINEL_JWT_SECRET", secret)
