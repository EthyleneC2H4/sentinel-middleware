# INTEGRATION — 把 Sentinel 接进你的 Agent 平台

Sentinel 是一层 **LLM 安全中间件**：鉴权 → 限流 → 注入拦截 → 哈希链审计，
外加沙箱工具执行。它不关心你的 agent 用什么框架——只要流量走 HTTP，就能被罩住。

两种接入形态：

| 形态 | 适用 | 你的代码改动 |
|---|---|---|
| A. ASGI 包装（SDK 式） | 你有自己的 FastAPI/Starlette 应用 | 3 行 |
| B. OpenAI 兼容透传网关 | 外部 agent（codex 等）直接以 Sentinel 为 LLM 端点 | 0 行（改配置） |

---

## A. ASGI 包装（任意 FastAPI 平台，3 行）

```python
from sentinel.config import load_config
from sentinel.gateway.app import create_app

sentinel = await create_app(load_config("sentinel.yaml"))
app = sentinel.asgi          # 直接 uvicorn 跑；或把你的路由挂进 create_app 的 api
```

要保留你自己的应用时，把你的 router 注册进 Sentinel 的 FastAPI 实例
（`create_app` 返回的 `sentinel.gateway` 中间件链包住整个 app）：

```python
sentinel.gateway.api.include_router(my_router, prefix="/my-api")
```

此后你的所有路由自动获得：每请求 trace_id、API-Key/JWT 鉴权、令牌桶限流、
token 预算双段记账、审计哈希链。`/v1/chat` 形状的请求额外获得注入扫描。

## B. OpenAI 兼容透传（外部 agent 零改造接入）

端点（语义完全一致，仅 wire 形状不同）：

- `POST /v1/chat/completions` —— OpenAI Chat Completions 形状
- `POST /v1/responses` —— OpenAI Responses API 形状（codex ≥0.148 必用）

中间件语义映射：

| 检查点 | 位置 | 透传路径上的行为 |
|---|---|---|
| 入站注入扫描 (a) | GuardrailMiddleware | 扫描 `messages[].content` / `instructions` + `input[]` 全部文本；命中即 400 `injection_blocked`，**不触上游** |
| RBAC / 限流 / 预算 | Auth/Ratelimit Middleware | 与原生端点一致 |
| 上游调用 | 配置的 `llm.*` | Responses 形状在此转换：developer→system、扁平 function 工具→嵌套、同回合 `function_call+前言文本` 合并为一条 tool_calls assistant（否则 chat 上游 400） |
| 出站脱敏 (c) | 路由出口 | 回复内容过 `redact()`（sk-/JWT/hex 形态）；`sentinel.redactions` 字段报告次数 |
| 审计 | AuditWriter | 每次交换落 `llm.passthrough` 事件（args/result digest + preview），入哈希链 |

**流式披露（诚实口径）**：`stream: true` 时由缓冲的完整上游响应合成 SSE 帧
（chat wire 合成 `chat.completion.chunk`；responses wire 合成标准类型化事件序列
`response.created → output_item.added/done → output_text.delta/done → response.completed`）。
TTFB = 全量生成时间——换取检查点 c 对流式同样生效。演示级取舍；生产化需增量脱敏。

### codex CLI 接入实录（2026-08-26 验证通过）

```toml
# $CODEX_HOME/config.toml
model_provider = "sentinel"
model = "deepseek-chat"          # 由网关钉住，此处仅为显示名
[model_providers.sentinel]
name = "Sentinel Gateway"
base_url = "http://127.0.0.1:8477/v1"
env_key = "SENTINEL_API_KEY"     # export SENTINEL_API_KEY=sk-demo-codex-…
wire_api = "responses"           # codex 0.148 起不再支持 "chat"
```

```bash
scripts/demo_codex.sh            # 一键：起网关 → codex exec 微任务 → 展示审计在案
```

转写样例见 [report/codex-transcript.txt](report/codex-transcript.txt)：
任务「创建 hello.py 并执行」全程经 Sentinel 完成，审计链 verify ok。
上游回退链：DeepSeek API → ollama 本地模型（`UPSTREAM=ollama`）→ curl 线协议演示。

### 典型平台组件 ↔ Sentinel 映射

| 平台常见组件 | Sentinel 对应 | 说明 |
|---|---|---|
| LLM Proxy / AI Gateway | 整个中间件链 + `/v1/*` 透传 | LiteLLM Proxy 的安全增强位 |
| API Key 管理 | `auth.py` + `admin create-key/revoke-key` | 租户/用户/工具白名单三级 |
| Rate limiter / quota | `mw/ratelimit.py` 双段预算 | rpm/burst + 日 token 预算 true-up |
| Prompt-injection filter | guardrail rules/ml/hybrid 三后端 | 公开数据集 P=0.965/R=0.414 |
| 审计日志 | `audit.py` JSONL 哈希链 | 防篡改可验证，锚点防截断 |
| Code interpreter sandbox | `sandbox/` 两级后端 | docker 后端为硬隔离主张 |

### 已知限制（与 README 缺口表一致）

- 单 worker 内存态（令牌桶/账本/会话）；多 worker 需外置状态
- local 沙箱文件系统/网络不隔离（硬指标只来自 docker/Linux CI）
- 出站掩码基于形态匹配，自定义 token 格式会穿透（Layer-B 实测 5/5 泄漏）
