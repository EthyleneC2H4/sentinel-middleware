# Sentinel · 中间件与运行边界

[返回首页](../README.zh-CN.md) · [English](guide.md)

## 能力总览

| 能力 | 你得到什么 | 佐证 |
|---|---|---|
| 🔐 鉴权 & RBAC | API-Key / JWT，按用户工具白名单，租户隔离 | `tests/test_auth*.py` |
| ⏱ 限流 & 预算 | 令牌桶 + 双段记账日 token 预算（true-up） | 专用 rpm=60 用例 |
| 🚧 注入防护 | 规则 ∪ 可选 ML 后端（`rules\|ml\|hybrid`），三个检查点 | 公开数据集 P = 0.965 |
| 🧾 防篡改审计 | JSONL 哈希链，锚点抗截断，崩溃自愈续链，一条命令校验 | kill-switch 演示 |
| 📦 沙箱执行 | docker 后端（硬隔离）/ 受限子进程（尽力而为） | Layer-A docker 层 |
| 🌐 受控出网 | 唯一网络通道：先查主机白名单再 fetch，查询词先脱敏 | search 通道攻击用例 |
| 🔭 OpenAI 透传 | `/v1/chat/completions` + `/v1/responses`（Responses API），含形状转换 | codex 实跑转写 |
| 🖥 Web 控制台 & OTel | 零构建单页：实时拦截流、链区块浏览器、一键校验；可选追踪 | 服务于 `/ui` |

**开销：每请求 ~0.033 ms**（bootstrap 95% CI 在并发 1/10/50 下均不含零）——
不足真实 LLM 往返延迟的 0.01%。

## 架构

```
client ──▶ Auth ──▶ Ratelimit ──▶ Guardrail ──▶ Audit ──▶ FastAPI 路由
           key/JWT   令牌桶        注入扫描         JSONL 哈希      /v1/chat  /v1/calc
           trace_id  token 预算    （检查点 a）      链审计          /v1/search  /v1/audit/*
                                                                │
                                              Agent loop：LLM ⇄ 工具
                                                ├─ RBAC 校验（逐调用白名单）
                                                ├─ 参数注入扫描（检查点 b）
                                                ├─ 可信工具：calc · search（受控出网）
                                                └─ 不可信 run_code ──▶ 沙箱
                                                     （docker --network none --read-only
                                                      | restricted_subprocess 尽力而为）
```

纯 ASGI 中间件类（不用 `BaseHTTPMiddleware`）；请求体只缓冲一次、下游回放。
错误统一渲染为信封 `{"error": {"code", "message", "trace_id"}}`，回显 `X-Trace-ID`。
审计记录链式哈希 `sha256(prev_hash + canonical_json(record))`；锚点文件抗尾部截断，
崩溃后启动自恢复续链。

## 性能

配对差值协议：同一确定性请求流先后打「全开安全栈」与「无中间件基线」，
秩配对差值报 bootstrap 95% CI（seed 42，B=2000），in-process ASGI transport。

| 并发 | 开销均值 (ms, 95% CI) |
|---|---|
| 1 | 0.033 [0.024, 0.042] |
| 10 | 0.033 [0.023, 0.042] |
| 50 | 0.033 [0.023, 0.044] |

绝对开销对并发平坦（固定工作量：JWT 校验、令牌桶、正则扫描、审计序列化）。
对照真实 LLM 往返（≥500 ms）即 <0.01%。复现：
`SENTINEL_BENCH=1 uv run python tests/perf/bench_overhead.py`。

## 已知边界

- **单 worker**：令牌桶、预算账本、会话历史均为进程内状态。多 worker 需要
  外置计数器（SQLite WAL / Redis）。
- **local 沙箱是尽力而为**：无文件系统/网络隔离（每次执行如实上报
  `net_enforced=False`）。请根据最新的 Docker 检查结果判断隔离行为。
- **出站脱敏基于模式匹配**：自定义格式 token 会穿透（见上方 Layer-B）。
- **流式透传为缓冲合成**：SSE 帧由完整上游响应合成以保证出站脱敏对流式同样生效；
  TTFB = 全量生成时间。
- 配置/脚本中的 demo key 已明确标注，仅供本地演示。

## 项目结构

```
src/sentinel/
├── mw/            # 纯 ASGI 中间件：base, auth, ratelimit, guardrail, audit
├── gateway/app.py # 显式链组装 + 路由（含 OpenAI 透传）
├── runtime/       # agent loop、两级工具注册表、LLM fixtures
├── sandbox/       # ExecutionBackend：docker | restricted_subprocess
├── obs/tracing.py # 可选 OTel 追踪（no-op 降级）
├── redteam.py     # Layer-B 场景执行器（离线 + live）
├── webui.py       # 零构建控制台页面
└── demo.py        # kill-switch 流程（核心有单测）
tests/security/    # attacks.yaml（Layer-A）· layerb_scenarios.yaml（Layer-B）· benign.yaml
report/            # 完整技术报告（含全部复现命令）
docs/              # 下游 track 复用的沙箱接口 RFC
```

## 文档

| 文档 | 内容 |
|---|---|
| [report/report.md](../report/report.md) | 完整技术报告：方法论、全部数字、缺陷日志 |
| [INTEGRATION.md](../INTEGRATION.md) | 三行 ASGI 包装 + OpenAI 透传语义 + 平台组件映射 |
| [docs/RFC-sandbox-interface.md](../docs/RFC-sandbox-interface.md) | 冻结的 `ExecutionBackend` 复用接口 |
| [data/CARD.md](../data/CARD.md) | 评测数据集与模型权重获取（镜像友好） |
