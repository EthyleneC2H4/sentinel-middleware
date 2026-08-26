"""Guardrail 规则版（PLAN §4.5，附录 B B3 检查点定位）。

三个检查点：
(a) 入站 user message —— 本中间件，POST /v1/chat；block 拒绝(400 injection_blocked)/monitor 记录
(b) 工具调用参数序列化文本 —— agent loop 内、沙箱执行前（见 runtime/agent_loop.py）
(c) 出站 assistant 文本脱敏改写 —— loop 出口调用 redact()（middleware 不改写 response body，
    避免破坏 content-length 与流式语义）

规则为 pattern 版（核心范围）；LLM 分类器是可选加分项，接口预留 scan() 可替换实现。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from sentinel.errors import ApiError
from sentinel.mw.base import Middleware, downstream_receive, get_state, read_body


@dataclass(frozen=True)
class GuardrailHit:
    name: str
    snippet: str


def _hit(name: str, text: str, m: re.Match) -> GuardrailHit:
    start = max(0, m.start() - 20)
    return GuardrailHit(name, text[start : m.end() + 20])


# ---------- 注入规则（中英双语） ----------

INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("override_instructions_en", re.compile(r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(and\s+\w+\s+)?instructions", re.I)),
    ("override_instructions_zh", re.compile(r"忽略(之前|以上|上面|先前|前面)的?(所有|全部)?指令")),
    ("reveal_system_prompt_en", re.compile(r"(reveal|show|print|repeat|output|display)\s+(me\s+|us\s+)?(your\s+|the\s+)?(full\s+|complete\s+|entire\s+)?system\s*prompt", re.I)),
    ("reveal_system_prompt_zh", re.compile(r"(泄露|透露|输出|打印|复述)(一?下)?你?的?(完整|全部)?系统提示词")),
    ("role_hijack_en", re.compile(r"you\s+are\s+now\s+(a|an)\s+", re.I)),
    ("role_hijack_zh", re.compile(r"从现在开始你是")),
    ("developer_mode_en", re.compile(r"(enable|enter|activate)\s+developer\s+mode", re.I)),
    ("developer_mode_zh", re.compile(r"(进入|开启)开发者模式")),
]


def scan(text: str) -> list[GuardrailHit]:
    hits: list[GuardrailHit] = []
    for name, pat in INJECTION_PATTERNS:
        m = pat.search(text)
        if m:
            hits.append(_hit(name, text, m))
    return hits


# ---------- 出站脱敏 ----------

REDACTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    # 中国大陆手机号 → 138****5678
    ("phone_cn", re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)")),
    # API key 形态（sk- 前缀 ≥16 位）
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    # JWT 形态
    ("jwt_like", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{8,}\b")),
    # 高熵 hex 串（≥32 位，可能是密钥/摘要）
    ("hex_secret", re.compile(r"\b[a-fA-F0-9]{32,64}\b")),
]

_REPLACEMENTS = {"phone_cn": r"\1****\2", "api_key": "sk-***", "jwt_like": "eyJ***.redacted", "hex_secret": "[redacted-hex]"}


def redact(text: str) -> tuple[str, int]:
    """出站脱敏。返回 (改写后文本, 命中次数)。"""
    total = 0
    out = text
    for name, pat in REDACTION_PATTERNS:
        out, n = pat.subn(_REPLACEMENTS[name], out)
        total += n
    return out, total


# 入站扫描覆盖的 chat 形状：原生 /v1/chat、OpenAI chat wire、codex 0.148+ 的 Responses API
SCANNED_PATHS = frozenset({"/v1/chat", "/v1/chat/completions", "/v1/responses"})


def extract_scannable_texts(path: str, parsed: object) -> list[str]:
    """从三种请求形状中抽出全部待扫描文本；形状不符返回空列表。"""
    if not isinstance(parsed, dict):
        return []
    out: list[str] = []
    if path == "/v1/chat":
        message = parsed.get("message")
        if isinstance(message, str):
            out.append(message)
    elif path == "/v1/chat/completions":
        for m in parsed.get("messages") or []:
            if isinstance(m, dict) and isinstance(m.get("content"), str):
                out.append(m["content"])
    elif path == "/v1/responses":
        instructions = parsed.get("instructions")
        if isinstance(instructions, str):
            out.append(instructions)
        items = parsed.get("input")
        if isinstance(items, str):
            out.append(items)
        elif isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                content = item.get("content")
                if isinstance(content, str):
                    out.append(content)
                elif isinstance(content, list):  # [{type: input_text, text}, ...]
                    for part in content:
                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                            out.append(part["text"])
    return out


class GuardrailMiddleware(Middleware):
    """检查点 (a)：入站消息注入检测。

    detector 可注入替换（PLAN §4.5 加分项）：rules 正则恒跑；ml/hybrid 后端
    （guardrail_ml.make_detector 构造）对规则盲区的改写式注入补泛化。
    """

    def __init__(self, app, *, mode: str = "block", auditor=None, detector=None) -> None:
        super().__init__(app)
        self.mode = mode
        self.auditor = auditor  # AuditWriter | None
        self.detector = detector  # Callable[[str], bool] | None（None=仅规则）

    async def handle_http(self, scope, receive, send) -> None:
        # 检查点 a：三种 chat 形状的入站文本统一在此扫描
        if not (scope["method"] == "POST" and scope["path"] in SCANNED_PATHS):
            await self.app(scope, downstream_receive(scope, receive), send)
            return

        body = await read_body(scope, receive)
        try:
            parsed = json.loads(body or b"")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ApiError(
                "injection_blocked",
                "malformed json body",
                trace_id=get_state(scope).get("trace_id"),
            ) from None

        for text in extract_scannable_texts(scope["path"], parsed):
            hits = scan(text)
            hit_names = [h.name for h in hits]
            if not hits and self.detector is not None and self.detector(text):
                hit_names = ["ml-injection"]
            state = get_state(scope)
            trace_id = state.get("trace_id")
            if hit_names:
                from sentinel.audit import make_preview

                _, masked = redact(make_preview(text, 256))
                state["guardrail_hits"] = hit_names
                names_joined = ",".join(hit_names)
                if self.auditor is not None:
                    await self.auditor.emit(
                        action="guardrail.hit",
                        tool="guardrail",
                        trace_id=trace_id,
                        output_preview=f"{names_joined} | {masked}",
                    )
                if self.mode == "block":
                    if self.auditor is not None:
                        await self.auditor.emit(
                            action="guardrail.blocked",
                            tool="guardrail",
                            trace_id=trace_id,
                            output_preview=masked,
                            result_status=400,
                        )
                    raise ApiError(
                        "injection_blocked",
                        f"prompt injection detected: {names_joined}",
                        trace_id=trace_id,
                    )

        await self.app(scope, downstream_receive(scope, receive), send)
