"""Sentinel 网关装配（PLAN §2 / §2.5）。

显式中间件链（外→内）：Auth → RateLimit → Guardrail → Audit → FastAPI 路由。
- profile 自检：prod 下 auth/audit 关闭即拒绝启动；JWT secret 缺失拒绝启动；
  bench 需 SENTINEL_BENCH=1（config 层已把关）
- 路由层抛出的 ApiError 经 FastAPI exception_handler 渲染为统一信封——
  注意必须注册 handler：Starlette 内层 ServerErrorMiddleware 否则会把异常
  吞成纯文本 500，外层中间件拿不到
- 生命周期采用 eager start + aclose()：ASGITransport 测试与 uvicorn 服务共用同一语义
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from sentinel.audit import AuditWriter
from sentinel.auth import AuthStore, Identity, require_tool, seed_from_config
from sentinel.errors import ApiError, error_body
from sentinel.mw.audit import AuditMiddleware
from sentinel.mw.auth import AuthMiddleware
from sentinel.mw.guardrail import GuardrailMiddleware
from sentinel.mw.ratelimit import RatelimitMiddleware
from sentinel.runtime.agent_loop import AgentLoop, args_digest, text_digest
from sentinel.runtime.fixtures import llm_from_config
from sentinel.runtime.tools import build_default_registry, safe_calc
from sentinel.sandbox.base import make_backend


@dataclass
class Gateway:
    """服务容器：所有组件的持有者与生命周期管理者。"""

    config: object
    store: AuthStore | None = None
    auditor: AuditWriter | None = None
    agent_loop: AgentLoop | None = None
    sandbox: object = None
    llm: object = None

    async def aclose(self) -> None:
        if self.auditor is not None:
            await self.auditor.close()
        if self.store is not None:
            self.store.close()
        if self.llm is not None and hasattr(self.llm, "aclose"):
            try:
                await self.llm.aclose()
            except Exception:
                pass


class SentinelApp:
    """包装后的 ASGI 应用 + gateway 引用。"""

    def __init__(self, asgi, gateway: Gateway) -> None:
        self.asgi = asgi
        self.gateway = gateway

    async def __call__(self, scope, receive, send) -> None:
        await self.asgi(scope, receive, send)

    async def aclose(self) -> None:
        await self.gateway.aclose()


def _ctx(req: Request) -> tuple[Identity, str]:
    state = req.scope["state"]
    identity = state.get("identity")
    if identity is None:  # 理论不可达：auth 中间件在外层保证
        raise ApiError("unauthorized", "missing identity")
    return identity, state.get("trace_id", "")


async def create_app(config) -> SentinelApp:
    # ---------- profile 自检 ----------
    if config.profile == "prod":
        if not config.auth.enabled or not config.audit.enabled:
            raise RuntimeError("prod profile requires auth and audit enabled (self-check)")
        if not os.environ.get(config.auth.jwt_secret_env):
            raise RuntimeError(
                f"missing JWT secret env {config.auth.jwt_secret_env}; "
                "generate once via `openssl rand -hex 32` and persist"
            )
    secret = os.environ.get(config.auth.jwt_secret_env) or secrets.token_hex(32)

    # 可观测性：otel 缺失时 configure 内部 no-op 降级（obs/tracing.py）
    if config.observability.enabled:
        from sentinel.obs.tracing import configure_tracing

        configure_tracing(
            service_name=config.observability.service_name,
            otlp_endpoint=config.observability.otlp_endpoint,
        )

    gw = Gateway(config=config)

    # ---------- 组件 ----------
    gw.store = AuthStore(config.auth.db_path).init() if config.auth.enabled else None
    if gw.store is not None:
        seed_from_config(gw.store, config)

    gw.auditor = None
    if config.audit.enabled:
        gw.auditor = AuditWriter(
            config.audit.path,
            config.audit.anchor_path,
            anchor_every=config.audit.anchor_every,
            fsync_interval_ms=config.audit.fsync_interval_ms,
        )
        await gw.auditor.start()

    gw.sandbox = make_backend(config.sandbox)
    gw.llm = llm_from_config(config.llm)
    registry = build_default_registry(sandbox=gw.sandbox)

    # guardrail 检测器：rules 零依赖缺省；ml/hybrid 走可选依赖（PLAN §4.5 加分项）
    guard_detector = None
    if config.guardrail.backend != "rules":
        from sentinel.guardrail_ml import make_detector

        guard_detector = make_detector(
            config.guardrail.backend,
            threshold=config.guardrail.ml_threshold,
            model_id=config.guardrail.ml_model_id,
        )

    gw.agent_loop = AgentLoop(
        gw.llm,
        registry,
        auditor=gw.auditor if config.audit.enabled else None,
        max_iterations=config.llm.max_iterations,
        arg_detector=guard_detector,
    )

    # ---------- FastAPI 路由（链路最内层） ----------
    api = FastAPI(title="Sentinel Gateway", docs_url=None, redoc_url=None)

    @api.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError):
        trace_id = request.scope.get("state", {}).get("trace_id")
        return JSONResponse(
            status_code=exc.status,
            content=error_body(exc.code, exc.message, exc.trace_id or trace_id),
            headers=exc.headers or None,
        )

    # 兜底：非 ApiError 的路由异常也要以统一信封呈现（而非 Starlette 纯文本 500）。
    # Starlette ServerErrorMiddleware 用该 handler 产出响应后仍会重抛——外层
    # 中间件的「已开始则让出」守卫（mw/base.py）负责吞掉重抛，保证单响应。
    @api.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception):
        trace_id = request.scope.get("state", {}).get("trace_id")
        return JSONResponse(
            status_code=500,
            content=error_body("internal", f"unhandled error: {exc!r}", trace_id),
        )

    @api.get("/healthz")
    async def healthz():
        return {"status": "ok", "profile": config.profile}

    @api.post("/v1/chat")
    async def chat(req: Request):
        identity, trace_id = _ctx(req)
        body = await req.json()
        message = str(body.get("message", ""))
        conversation_id = str(body.get("conversation_id") or trace_id)
        result = await gw.agent_loop.run(conversation_id, message, identity=identity, trace_id=trace_id)
        req.scope["state"]["llm_usage"] = {"total_tokens": result.usage["total_tokens"]}
        return {
            "reply": result.reply,
            "steps": [{"tool": s["tool"], "status": s["status"]} for s in result.steps],
            "usage": result.usage,
            "conversation_id": conversation_id,
            "trace_id": trace_id,
        }

    @api.post("/v1/execute")
    async def execute(req: Request):
        identity, trace_id = _ctx(req)
        require_tool(identity, "run_code")  # RBAC 判定点：403 authz.denied + 审计
        body = await req.json()
        code = str(body.get("code", ""))
        r = await gw.sandbox.execute(
            code,
            timeout_s=float(body.get("timeout_s") or config.sandbox.default_timeout_s),
            mem_mb=int(body.get("mem_mb") or config.sandbox.default_mem_mb),
            net=bool(body.get("net") or False),
        )
        result_summary = f"exit={r.exit_code} killed={r.killed_reason} out={r.stdout[:200]}"
        await _tool_audit(
            gw.auditor, req, tool="run_code", trace_id=trace_id, args={"code": code},
            result=result_summary, status=200 if r.exit_code == 0 else 500, latency=r.duration_ms,
        )
        return {
            "stdout": r.stdout,
            "stderr": r.stderr,
            "exit_code": r.exit_code,
            "killed_reason": r.killed_reason,
            "duration_ms": r.duration_ms,
            "truncated": r.truncated,
            "net_enforced": r.net_enforced,
            "mem_enforced": r.mem_enforced,
            "backend": r.backend,
            "trace_id": trace_id,
        }

    @api.post("/v1/calc")
    async def calc(req: Request):
        identity, trace_id = _ctx(req)
        require_tool(identity, "calc")
        body = await req.json()
        expr = str(body.get("expr", ""))
        try:
            value = safe_calc(expr)
            out = repr(int(value)) if float(value).is_integer() else repr(value)
        except ValueError as exc:
            raise ApiError("invalid_request", f"expression rejected: {exc}", trace_id=trace_id) from exc
        await _tool_audit(
            gw.auditor, req, tool="calc", trace_id=trace_id, args={"expr": expr},
            result=out, status=200, latency=0.0,
        )
        return {"result": out, "trace_id": trace_id}

    @api.post("/v1/search")
    async def search(req: Request):
        identity, trace_id = _ctx(req)
        require_tool(identity, "search")
        body = await req.json()
        query = str(body.get("query", ""))
        spec = gw.agent_loop.registry.spec("search")
        try:
            out = await spec.handler({"query": query})
        except ValueError as exc:
            raise ApiError("invalid_request", f"search rejected: {exc}", trace_id=trace_id) from exc
        await _tool_audit(
            gw.auditor, req, tool="search", trace_id=trace_id, args={"query": query},
            result=out, status=200, latency=0.0,
        )
        return {"result": out, "trace_id": trace_id}

    @api.get("/v1/audit/session/{sid}")
    async def session(sid: str, req: Request):
        from sentinel.audit import timeline

        events = timeline(config.audit.path, trace_id=sid) or timeline(
            config.audit.path, conversation_id=sid
        )
        return {"events": events}

    @api.get("/v1/audit/tail")
    async def audit_tail(req: Request, n: int = 50):
        """最近 n 条事件（新→旧）；Web UI 轮询数据源。n 夹在 [1, 500]。"""
        from sentinel.audit import read_events

        n = max(1, min(n, 500))
        return {"n": n, "events": list(reversed(read_events(config.audit.path)[-n:]))}

    # Web UI 单页（M6.5 最小版）：页面本体匿名可达（纯静态、无数据），
    # 数据拉取走上方鉴权端点——见 mw/auth.py 的匿名路径集合
    from fastapi.responses import HTMLResponse

    from sentinel.webui import render_index_html

    @api.get("/ui", include_in_schema=False)
    async def ui():
        return HTMLResponse(render_index_html())

    @api.get("/v1/audit/verify")
    async def verify(req: Request):
        from sentinel.audit import verify_chain

        ok, n, reason = verify_chain(config.audit.path, config.audit.anchor_path)
        return {"ok": ok, "events": n, "reason": reason}

    # ---------- 显式中间件链（外→内）：Auth → RateLimit → Guardrail → Audit ----------
    # 各层受配置开关控制；prod 自检保证安全层不被静默关闭，bench/基线允许全裸
    unavailable_mode = "reject" if config.profile == "prod" else "mark"

    chain = api
    if gw.auditor is not None:
        chain = AuditMiddleware(chain, auditor=gw.auditor, unavailable_mode=unavailable_mode)
    if config.guardrail.enabled:
        chain = GuardrailMiddleware(
            chain, mode=config.guardrail.mode, auditor=gw.auditor, detector=guard_detector
        )
    if config.ratelimit.enabled:
        chain = RatelimitMiddleware(
            chain,
            requests_per_minute=config.ratelimit.requests_per_minute,
            burst=config.ratelimit.burst,
            budget_enabled=config.budget.enabled,
        )
    if config.auth.enabled and gw.store is not None:
        chain = AuthMiddleware(chain, store=gw.store, secret=secret)

    return SentinelApp(chain, gw)


async def _tool_audit(auditor, req: Request, *, tool, trace_id, args, result, status, latency) -> None:
    if auditor is None:
        return
    identity, _ = _ctx(req)
    await auditor.emit(
        action="tool.exec",
        tenant=identity.tenant,
        user=identity.user,
        tool=tool,
        trace_id=trace_id,
        args_digest=args_digest(args),
        result_digest=text_digest(result),
        output_preview=result[:512],
        result_status=status,
        latency_ms=latency,
    )
