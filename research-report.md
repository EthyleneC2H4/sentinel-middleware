# Track 1 调研报告 — 构建轻量级 Agent 中间件

> 调研日期：2026-08-25 ｜ 方式：Web 搜索 + 开源项目分析

## 一、赛事溯源

**未找到与「Agent Platform Starter Kit + Codex CLI Runtime」精确匹配的公开赛事**，该 Track 大概率是内部活动或尚未被搜索引擎索引。最接近的线索：

- [Elnora AI Agent Hackathon Starter Kit](https://github.com/Elnora-AI/elnora-ai-agent-hackathon-starter-kit)：允许选手选用 Codex CLI 作编程 agent 的赛事套件
- [Moru AI Agent Hackathon](https://github.com/moru-ai/hackathon-starter)：Claude Agent SDK + 云沙箱构建 agent 应用，含评审标准
- [Agent37 Platform Starter Kit](https://github.com/agent37-platform/starter-kit)：全栈 agent 平台 fork-and-rebrand 模板（auth/chat/files/集成）
- [Google agent-starter-pack](https://github.com/GoogleCloudPlatform/agent-starter-pack)：官方模板，自带前端 playground、Vertex 后端、OTel 可观测

「Codex CLI Runtime」暗示平台形态为：前端 + 后端 API + 以 OpenAI Codex CLI 为执行 harness + Docker 化运行环境。

## 二、可参考的开源 Starter Kit 替身

| 项目 | Stars | 架构简述 |
|---|---|---|
| [Open WebUI](https://github.com/open-webui/open-webui) | ~149k | Svelte 前端 + FastAPI 后端；per-user 访问控制；Open Terminal 组件提供每用户隔离容器 |
| [OpenHands](https://github.com/All-Hands-AI/OpenHands) | 64k+ | Software Agent SDK 四包架构：事件溯源状态 + FastAPI agent_server + Docker workspace，CLI/UI 共享核心 |
| [LibreChat](https://github.com/danny-avila/LibreChat) | ~42k | MIT 多用户多供应商平台：MCP、子 agent、内置多用户认证 |
| [litellm-agent-platform](https://github.com/codeaudit/litellm-agent-platform) | 小型 | 自托管 coding agent 基础设施：K8s/Docker 沙箱 + 凭据保险库 + Web UI/API，与本赛题形态最像 |
| [paradigmxyz/centaur](https://github.com/paradigmxyz/centaur) | 小型 | 会话级 K8s 沙箱、默认拒绝网络策略、凭据占位符由代理换真值 |

**前三个当"平台本体"替身，后两个本身即是"平台+中间件"的答题范本。**

## 三、中间件技术选型

**身份认证**：**API Key 最轻**（哈希入库+中间件校验），JWT 适合多用户会话，OIDC 接企业 IdP。成熟范式见 [LiteLLM 多租户网关](https://docs.litellm.ai/docs/proxy/multi_tenant_architecture)：**Org→Team→User→Key 四层边界**，每层挂预算/限速/模型权限；[JWT→Virtual Key 映射](https://docs.litellm.ai/docs/proxy/jwt_key_mapping)支持首次请求自动注册虚拟钥匙。Demo 用 API Key+用户表即可达标。

**审计追踪**：[Langfuse](https://github.com/langfuse/langfuse)（~32k★，MIT 可自托管）v4 为 OTel-native，tool call 是一等观测类型并自带成本核算，但**审计日志与 RBAC 属商业版**；[Phoenix](https://github.com/Arize-ai/phoenix) 是纯 OTel 备选（60 轮基准两者捕获率打平）。**自建方案：append-only 审计表（who/when/prompt/tool/args/result/tokens/cost）+ OTel 导出，demo 最可控。**

**安全沙箱对比**：

| 方案 | 隔离强度 | 冷启动 | 轻量可行性 |
|---|---|---|---|
| Docker 原生（`--network none`、mem/cpu/pids 限制、非 root） | 低-中 | 秒级 | 最高 |
| [gVisor](https://github.com/google/gvisor) | 中高（用户态内核拦 syscall，约 10–30% I/O 开销） | 容器级 | 仅 Linux |
| Firecracker | 强（独立内核，~125ms，<5MiB） | 快 | 需 KVM |
| [microsandbox](https://github.com/microsandbox/microsandbox) | 强（KVM/**Apple Hypervisor.framework**，<100ms，OCI 兼容） | 快 | **~7.9k★，macOS 可本地跑** |
| [E2B](https://github.com/e2b-dev/E2B) | 强（托管 Firecracker） | <100ms | 依赖云服务 |

**结论：Docker 受限容器是保底，microsandbox 是差异化亮点**——评委笔记本上即可演示微虚机级隔离。经验法则：不可信输入至少 gVisor 级，触生产凭据需 microVM 级。

**其他方向**：速率限制用 Redis 令牌桶；成本核算用 tiktoken 计量×价目表按 key 聚合；prompt 注入防护走"规则引擎+分类器"双轨（[LlamaFirewall/Prompt Guard](https://github.com/meta-llama/PurpleLlama)、[ClawGuard](https://github.com/Claw-Guard/ClawGuard) 在工具边界做 ALLOW/DENY/APPROVE 三态）；权限分级用工具级 RBAC + 参数 schema 白名单。

## 四、可行性建议

**推荐架构（FastAPI 网关中间件链）**：

```
前端 → FastAPI 网关
 ├─ Auth：API Key/JWT 校验，注入 user context
 ├─ RateLimit：令牌桶 RPM/TPM
 ├─ Audit：请求/响应/工具调用结构化落 SQLite（append-only）
 ├─ Policy：工具白名单 + 注入黑名单正则
 └─ /execute → SandboxExecutor：docker run --rm --network none
     --memory 512m --pids-limit 100 非 root，超时强杀
LLM 层统一经 LiteLLM SDK 计 token/cost 回写审计表
```

模块划分：identity / ratelimit / audit / policy / sandbox 五个中间件 + 一个审计查询仪表盘页。**工作量：单人 1.5–2 天出完整 MVP**（认证 0.5d、审计 0.25d、沙箱 0.5d、限流+成本 0.25d、仪表盘 0.5d）；microsandbox 替换或 Langfuse 集成各 +0.5d。

## 推荐方案

**FastAPI 网关中间件链 = API Key 认证 + SQLite append-only 审计 + Docker 无网络受限容器沙箱 + 令牌桶限流 + 成本核算**，加分项按性价比排序：① microsandbox 微虚机（演示隔离强度跃迁）；② Langfuse OTel 埋点；③ 工具调用人工审批三态。该组合同时覆盖题目"更安全、可观测、可扩展"三个关键词，全组件本地可跑通；现场演示"一次恶意代码执行的拦截 + 审计回放"说服力最强。
