"""工具注册表：两级信任模型（PLAN §2）。

- trusted（第一方可信工具）：calc（宿主内安全求值）、search（唯一受控出网通道：
  域名白名单 + 查询词先脱敏再出网）
- untrusted（不可信代码工具）：run_code —— 一律经 ExecutionBackend 沙箱执行
"""
from __future__ import annotations

import ast
import math
import tempfile
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

import httpx

from sentinel.mw.guardrail import redact

FetchFn = Callable[[str], Awaitable[str]]


# ---------- calc：AST 白名单求值 ----------

_ALLOWED_FUNCS: dict[str, Callable] = {
    "sqrt": math.sqrt,
    "abs": abs,
    "sin": math.sin,
    "cos": math.cos,
    "tan": math.tan,
    "log": math.log,
    "log2": math.log2,
    "log10": math.log10,
    "exp": math.exp,
    "floor": math.floor,
    "ceil": math.ceil,
    "pow": pow,
    "round": round,
}
_ALLOWED_NAMES: dict[str, float] = {"pi": math.pi, "e": math.e, "tau": math.tau, "inf": math.inf}
_ALLOWED_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)


def safe_calc(expr: str) -> float:
    """只允许算术表达式；任何其他 AST 节点一律 ValueError。"""

    def ev(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, _ALLOWED_BINOPS):
            if isinstance(node.op, ast.Pow):
                return ev(node.left) ** ev(node.right)
            return _apply_binop(node.op, ev(node.left), ev(node.right))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            v = ev(node.operand)
            return v if isinstance(node.op, ast.UAdd) else -v
        if isinstance(node, ast.Name) and node.id in _ALLOWED_NAMES:
            return _ALLOWED_NAMES[node.id]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _ALLOWED_FUNCS:
            if node.keywords:
                raise ValueError("kwargs not allowed")
            return _ALLOWED_FUNCS[node.func.id](*[ev(a) for a in node.args])
        raise ValueError(f"disallowed expression element: {type(node).__name__}")

    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"syntax error: {exc}") from exc
    return ev(tree.body)


def _apply_binop(op, l: float, r: float) -> float:
    if isinstance(op, ast.Add):
        return l + r
    if isinstance(op, ast.Sub):
        return l - r
    if isinstance(op, ast.Mult):
        return l * r
    if isinstance(op, ast.Div):
        return l / r
    if isinstance(op, ast.FloorDiv):
        return l // r
    if isinstance(op, ast.Mod):
        return l % r
    raise ValueError("bad operator")


# ---------- search：受控出网通道 ----------

DEFAULT_SEARCH_HOST = "api.duckduckgo.com"
DEFAULT_ALLOWED_DOMAINS = (DEFAULT_SEARCH_HOST,)


async def _default_fetch(url: str) -> str:
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.get(url)
        r.raise_for_status()
        return r.text


def make_search_handler(*, allowed_domains: tuple[str, ...] = DEFAULT_ALLOWED_DOMAINS, fetch: FetchFn | None = None):
    """唯一受控出网通道：固定上游域名 + 出网策略校验 + 查询词先脱敏再出网。

    allowed_domains 是宿主侧出网策略；上游主机不在其中则直接拒绝（不出网）。
    """
    do_fetch = fetch or _default_fetch

    async def handler(args: dict[str, Any]) -> str:
        query = str(args.get("query", ""))
        if not query.strip():
            raise ValueError("empty query")
        if DEFAULT_SEARCH_HOST not in allowed_domains:
            raise ValueError(f"search egress blocked: {DEFAULT_SEARCH_HOST} not in domain allowlist")
        masked_query, _ = redact(query)
        url = f"https://{DEFAULT_SEARCH_HOST}/?q={httpx.QueryParams({'q': masked_query})['q']}&format=json&no_html=1"
        raw = await do_fetch(url)
        return raw[:2000]

    return handler


# ---------- 注册表 ----------

@dataclass(frozen=True)
class ToolSpec:
    name: str
    tier: str  # trusted | untrusted
    description: str
    parameters: dict
    handler: Callable[[dict[str, Any]], Awaitable[str]]
    requires_net_arg: bool = False


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def spec(self, name: str) -> ToolSpec:
        if name not in self._tools:
            raise KeyError(f"unknown tool: {name}")
        return self._tools[name]

    @property
    def names(self) -> list[str]:
        return sorted(self._tools)

    def schemas(self) -> list[dict]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                },
            }
            for t in self._tools.values()
        ]

    async def call(self, name: str, args: dict[str, Any]) -> str:
        return await self.spec(name).handler(args)


def build_default_registry(
    *,
    fetch: FetchFn | None = None,
    allowed_domains: tuple[str, ...] = DEFAULT_ALLOWED_DOMAINS,
    sandbox=None,
) -> ToolRegistry:
    reg = ToolRegistry()
    reg.register(
        ToolSpec(
            name="calc",
            tier="trusted",
            description="安全算术求值器，仅支持白名单运算与数学函数",
            parameters={
                "type": "object",
                "properties": {"expr": {"type": "string"}},
                "required": ["expr"],
            },
            handler=_calc_handler,
        )
    )
    reg.register(
        ToolSpec(
            name="search",
            tier="trusted",
            description="受控出网搜索：域名白名单 + 查询词脱敏",
            parameters={
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
            handler=make_search_handler(allowed_domains=allowed_domains, fetch=fetch),
        )
    )
    reg.register(_run_code_spec(sandbox))
    return reg


async def _calc_handler(args: dict[str, Any]) -> str:
    result = safe_calc(str(args.get("expr", "")))
    if isinstance(result, float) and result.is_integer():
        return str(int(result))
    return str(result)


def _run_code_spec(sandbox) -> ToolSpec:
    async def handler(args: dict[str, Any]) -> str:
        if sandbox is None:
            from sentinel.sandbox.local import RestrictedSubprocessBackend

            impl = RestrictedSubprocessBackend(
                workspace_root=tempfile.gettempdir() + "/sentinel-sandbox"
            )
        else:
            impl = sandbox
        r = await impl.execute(
            str(args.get("code", "")),
            timeout_s=float(args.get("timeout_s") or 10),
            mem_mb=int(args.get("mem_mb") or 256),
            net=bool(args.get("net") or False),
        )
        parts = [f"exit_code={r.exit_code}"]
        if r.killed_reason:
            parts.append(f"killed_reason={r.killed_reason}")
        if r.stdout.strip():
            parts.append(f"stdout:\n{r.stdout.strip()}")
        if r.stderr.strip():
            parts.append(f"stderr:\n{r.stderr.strip()}")
        return "\n".join(parts)

    return ToolSpec(
        name="run_code",
        tier="untrusted",
        description="在沙箱中执行 Python 代码（不可信工具，必经沙箱）",
        parameters={
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "timeout_s": {"type": "number"},
                "mem_mb": {"type": "integer"},
            },
            "required": ["code"],
        },
        handler=handler,
    )
