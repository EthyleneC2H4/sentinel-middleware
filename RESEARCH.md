# Track 1 — 轻量级 Agent 中间件：调研与方案

## 一、任务理解

主办方提供完整 Agent 平台 Starter Kit（前端、后端 API、Codex CLI Runtime、Docker），但**故意不含**三类中间件：
- **身份认证**（AuthN/AuthZ）
- **审计追踪**（Audit Trail）
- **安全沙箱**（Sandbox）

要求：自选并实现一套**有意义的中间件**，让平台更**安全 / 可观测 / 可扩展**。

评分隐含要点：
1. 不是堆功能，而是选一套有内在逻辑的组合（如「认证→审计→沙箱」构成一条安全链）
2. 需要证明中间件真的有价值：延迟开销、拦截攻击案例、审计可回放
3. 与 Codex CLI Runtime 的集成方式是关键难点

## 二、现状：没有 Starter Kit 的应对

我们手上没有主办方的 kit，两条路线：

| 路线 | 做法 | 优劣 |
|---|---|---|
| A. 自建最小平台 | 自己写一个微型 Agent 平台骨架（FastAPI 后端 + 简单前端/CLI + 工具调用循环），再叠加中间件 | 完全可控、演示闭环；工作量中等 |
| B. 借用开源等价物 | 用开源 agent 运行时（如 LangGraph / OpenHands / 自写 Codex CLI wrapper）当被代理对象 | 更接近真实场景；但受制于外部项目复杂度 |

**推荐 A+B 混合**：自建轻量平台内核（几百行），同时支持把任意 CLI（含 codex）包进沙箱执行，展示通用性。

## 三、业界参照系（调研结论）

| 参照物 | 可借鉴的点 |
|---|---|
| **LiteLLM Proxy** | API-Key 认证、预算/限流、guardrails、审计日志、团队 RBAC —— 企业网关的成熟形态 |
| **OpenTelemetry GenAI 语义约定** | `gen_ai.*` span 属性标准；一次请求 = HTTP→auth→guardrail→LLM call 单棵 trace 树 |
| **E2B / OpenSandbox** | 沙箱生命周期管理：create→exec(stream)→delete，会话粘性、跨租户隔离 |
| **MCP 网关模式** | 工具级 allowlist、参数级过滤、JWT 签名零信任 |

## 四、建议方案：「Sentinel」三层中间件链

一个 ASGI/FastAPI 中间件栈 + 沙箱子系统，讲一个完整的安全故事：

```
Client ──▶ [1] Auth 层   ──▶ [2] Audit 层 ──▶ [3] Sandbox 层 ──▶ Agent Runtime (LLM + tools)
            API-Key/JWT       结构化审计日志      Docker/受限子进程
            租户/配额          哈希链防篡改        资源限制/网络隔离
            RBAC              OpenTelemetry trace
```

核心组件（全部可插拔、带开关配置）：
1. **AuthMiddleware**：API-Key + JWT，租户模型，按 key 的工具权限 allowlist、速率限制与 token 预算
2. **AuditMiddleware**：JSONL 审计日志（谁、何时、调用什么工具、参数摘要、结果状态），**哈希链**（每条记录 hash 含前条 hash）实现防篡改可验证；同时输出 OTel 兼容 trace
3. **SandboxExecutor**：Agent 生成的代码/命令进沙箱执行——本机开发期用受控 `subprocess`（超时、内存、文件系统白名单），部署形态用 Docker 容器（网络禁用、只读 rootfs）；演示拦截典型攻击（`rm -rf`、读密钥、外发数据）
4. **观测面板**：简单 dashboard 或 CLI 报表：请求数、拦截数、延迟分布、单次会话的完整审计回放

## 五、评估设计

- **安全性**：内置攻击测试集（10+ 案例：路径穿越、环境变量窃取、网络外传、无限循环、fork 炸弹），展示全部被拦截
- **性能**：中间件叠加后的 p50/p99 延迟开销（目标：< 10ms 不含沙箱启动）
- **可用性**：一个 demo 会话从登录→对话→跑代码→审计回放全流程录屏/截图

## 六、里程碑

1. M1：平台骨架 + Auth 中间件（可运行的最小闭环）
2. M2：Audit 中间件 + 哈希链 + OTel trace
3. M3：Sandbox 执行器 + 攻击测试集
4. M4：性能压测报告 + 演示视频/文档

## 七、风险

- 本机是 macOS：Docker sandbox 需要 Docker Desktop/OrbStack；需确认是否安装，否则退化到受限子进程方案并在文档说明
- 「Codex CLI Runtime」集成：无官方 kit 时以通用 CLI 包装器形式呈现，强调架构兼容性
