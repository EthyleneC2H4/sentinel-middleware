# Track 1 详细方案 —「Sentinel」轻量级 Agent 中间件

> 版本 **v2.1**（2026-08-26，实施启动前缺陷评审增补见附录 B；v2.0 经可行性 / 评分对齐 / 技术深度 / 安全红队四视角对抗评审）｜前置调研见 [RESEARCH.md](./RESEARCH.md)｜变更索引见附录 A / B

## 0. v2.0 修订要点（评审驱动）

1. **补齐「官方 Starter Kit 接入路径」**：v1 只证明架构通用性、未落地「装进官方平台」这一评分对象。v2 将接入动作升级为一等目标（§1.1、§7 M0）。
2. **Docker 验收场地迁出 AutoDL**：经查证 AutoDL 容器实例不支持 Docker（官方文档明示，裸金属需包月）。改用 OrbStack 本地 + GitHub Actions Linux CI 双退路（§7）。
3. **拦截率主张重构为可防御版本**：Layer-A 确定性层（预注册攻击集）100% 硬指标 + Layer-B LLM 红队报分布 + 良性任务误拦截率 = 0；local 后端明确 best-effort 定位，硬指标由 docker 后端在 Linux CI 上背书（§5）。
4. **审计哈希链补齐工程规格**：并发串行化（单写者）、fsync 组提交、崩溃续链、链头锚点防截断——否则 ★核心亮点与 <15ms 指标都立不住（§4.3）。
5. **性能协议重写**：mock LLM endpoint 隔离、n≥1000 × 并发三档 × 3 轮、配对差值定义、占比叙事框架（§6）。
6. **排期诚实化**：P0/P1/P2 MoSCoW 裁剪阶梯绑定触发规则；Web UI 从 M7 隐藏工作量中前置；Guardrail 规则版升为核心范围以修复 §5 注入类攻击的内部矛盾（§4.5、§7、§8）。
7. **本机实测事实入册**（2026-08-26）：macOS 上 `resource.setrlimit(RLIMIT_AS, …)` 抛 `ValueError` 不可用、`:(){ :|:& };:` 在 sh 下是语法错误（bash 才解析执行）、fork 炸弹曾真实饱和本机进程表——已分别落入 §4.4 与 §5 的设计修正。

## 1. 项目定位

一句话：给一个最小可用的 Agent 平台装上「**认证 → 审计 → 沙箱**」三层安全中间件链，并用攻击测试集和性能压测证明每一层的必要性。

**为什么是这三层**：它们构成一条完整的信任链——Auth 回答「谁在用」，Audit 回答「他做了什么」，Sandbox 回答「他能不能伤害我」。三者单独都不构成安全，组合起来才是一个可讲完整故事的安全体系。

### 1.1 与主办方 Starter Kit 的关系（v2 新增）

赛题的评分对象是「装在官方平台上的中间件」，而我们手上没有 kit。三条并行动作把「没拿到 kit」转化为「随时可装」：

| 动作 | 内容 | 时点 |
|---|---|---|
| a. 索取 kit | 通过比赛官方渠道索取 Starter Kit 与集成文档；拿到则按官方形态适配，拿不到走 b/c | D0 起，写入 §7 外部依赖 |
| b. 可移植形态 | Sentinel 打包为可 pip 安装的纯 ASGI 包；README 提供《接入任意 FastAPI 平台》三行代码示例 + 《如何映射到官方 Starter Kit》一节：auth 挂哪层路由、audit 包哪些端点、sandbox 替换哪个 exec 入口 | M8 前完成文档 |
| c. 真实集成演示 | 用 `codex exec` 经 Sentinel 代理执行一个编码任务：全部命令入审计链、危险命令被沙箱拦截并录屏（codex 不可用时回退 ollama 跑同一脚本） | M6 验收内容 |

## 2. 总体架构

```
┌─────────────────────────────────────────────────────────────┐
│                        Client (Web UI / CLI)                 │
└──────────────┬──────────────────────────────────────────────┘
               │ HTTP (API-Key 或 JWT)
┌──────────────▼──────────────────────────────────────────────┐
│                     Sentinel Gateway (FastAPI/ASGI)          │
│                                                              │
│  M1 AuthMiddleware      M2 RateLimitMiddleware               │
│   · API-Key / JWT        · 令牌桶限流                         │
│   · 租户解析              · token 预算预扣+校正                │
│   · 工具级权限 allowlist                                      │
│                                                              │
│  M3 GuardrailMiddleware（规则版核心）                          │
│   · Prompt 注入检测（pattern 规则）· 敏感信息脱敏              │
│                                                              │
│  M4 AuditMiddleware                                          │
│   · 结构化 JSONL 审计事件（哈希链+锚点防篡改防截断）            │
│   · trace_id 盖章（span 生产归 obs/tracing.py）               │
│                                                              │
│  Agent Runtime（被保护对象，见 §4.6 循环契约）                  │
│   · LLM 调用循环 + 两级工具分类                                │
│         │                                                    │
│         ├─ 不可信代码工具 run_code/cli_tool                    │
│         │     └─▶ SandboxExecutor（ExecutionBackend 抽象）    │
│         │           · backend=restricted_subprocess（开发态） │
│         │           · backend=docker（部署态，网络禁用）        │
│         └─ 第一方可信工具 search/calc（宿主侧 ToolProtocol）    │
│               · search = 受控出网通道：域名白名单+查询词脱敏     │
└──────────────────────────────────────────────────────────────┘
```

设计原则：
- **中间件可插拔，但分 profile**：`profile: bench | prod`。bench 用于 §5/§6 消融实验（关掉任意一层仍能跑）；prod 下网关启动自检强制 auth 与 audit 开启，否则拒绝启动。bench 覆盖仅在环境变量 `SENTINEL_BENCH=1` 时生效。配一条 pytest 断言「prod profile 关掉任一核心层时无法启动」——消融自由与生产基线机制上隔离。
- **审计不可绕过**：沙箱执行的输入输出也进审计链；审计层自身只追加不修改；prod profile 下 audit 无开关。
- **两级工具信任模型**（v2 新增）：不可信代码工具走沙箱 `execute(code)->ExecResult`；search/calc 是第一方可信工具，宿主侧实现为独立 `ToolProtocol` 返回结构化结果——search 显式定义为唯一受控出网通道（域名白名单 + 查询词脱敏），并进入攻击集覆盖（「注入后把秘密塞进 search 查询外传」）。

### 2.5 对外路由表、错误信封与 trace 规范（v2.1 增补）

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/healthz` | 匿名 | 存活探针（不进审计链） |
| POST | `/v1/chat` | key/JWT | Agent 循环：`{conversation_id?, message}` → `{reply, steps[], usage, trace_id}` |
| POST | `/v1/execute` | key/JWT + allowlist(run_code) | 直通沙箱执行——Layer-A 攻击 harness 的主靶点 |
| POST | `/v1/calc` `/v1/search` | key/JWT + allowlist | 第一方可信工具直通端点（search 外传用例靶点） |
| GET | `/v1/audit/session/{id}` | key/JWT | 按 conversation_id / trace_id 聚合会话时间线 |
| GET | `/v1/audit/verify` | key/JWT | verify_chain 结果（哈希链 + 锚点双重校验） |

- **统一错误信封**：所有非 2xx 返回 `{"error":{"code","message","trace_id"}}`；code 枚举：`unauthorized / forbidden / authz.denied / rate_limited / budget_exceeded / injection_blocked / payload_too_large / sandbox_unavailable / audit_unavailable / internal`。
- **trace_id**：auth 层生成 `uuid4().hex`（不信任客户端传入），写入 request scope 并以 `X-Trace-ID` 响应头回显；audit 与 OTel 共享该 contextvar 关联。
- **凭证传输**：`Authorization: Bearer <sk-…｜eyJ…>` 或 `X-API-Key`，按前缀区分 API-Key 与 JWT。

## 3. 目录结构（规划）

```
track1-agent-middleware/
├── RESEARCH.md / PLAN.md
├── pyproject.toml            # uv 管理，python>=3.11；pip 可安装（支撑 §1.1b）
├── config/
│   ├── sentinel.yaml         # prod profile：中间件配置、租户种子数据
│   └── sentinel.bench.yaml   # bench profile：压测专用（限流上调等）
├── src/sentinel/
│   ├── gateway/app.py        # FastAPI 装配 + ASGI 栈 + profile 启动自检
│   ├── runtime/agent_loop.py # agent 循环（契约见 §4.6）
│   ├── runtime/tools.py      # 工具注册表（两级分类）
│   ├── runtime/fixtures.py   # record-replay LLM fixture（演示兜底+压测 mock 共用）
│   ├── mw/auth.py            # API-Key+JWT、租户、RBAC、凭证管理 CLI
│   ├── mw/ratelimit.py       # 令牌桶 + 双段预算
│   ├── mw/guardrail.py       # 注入 pattern 规则 / 出站脱敏
│   ├── mw/audit.py           # JSONL 哈希链审计 + 锚点 + 查询器
│   ├── sandbox/base.py       # ExecutionBackend 抽象 + 接口 RFC 落点
│   ├── sandbox/local.py      # 受限子进程后端（best-effort，见已知缺口表）
│   ├── sandbox/docker.py     # Docker 后端（加固清单见 §4.4）
│   └── obs/tracing.py        # OTel span 生产与 BatchSpanProcessor 导出
├── web/                      # 单页前端：登录、对话、审计查看（M6.5 最小版先行）
├── tests/
│   ├── security/attacks.yaml # Layer-A 攻击用例库（模板+变异，预注册版本号）
│   ├── security/benign.yaml  # 良性任务集（误拦截率对照）
│   ├── security/test_attacks.py
│   └── perf/bench_overhead.py# 分层延迟压测（协议见 §6）
├── deploy/docker-compose.yml # gateway + docker-sandbox 预览环境
└── report/report.md          # 技术报告（含 Related Work 与 ADR）
```

## 4. 各模块详细设计

### 4.1 认证与授权（auth.py）
- **凭证模型**：静态 `sk-…` API-Key（高熵随机串，SHA-256 哈希存 SQLite——高熵下无需 argon2id，理由写入报告；若未来允许弱口令式 key 则换 argon2id）签发 JWT（短期），双轨并存
- **JWT 规格**：HS256；签名密钥由 bootstrap 脚本一次性生成并存 env/挂载 secret 文件，保证网关重启后会话不失效；有效期上限 24h；报告提及 Ed25519 非对称备选
- **租户/主体**：`tenant → user → key` 三级；每个 key 绑定 `tool_allowlist`、`rate_limit`、`daily_token_budget`
- **凭证签发入口**：`python -m sentinel.admin create-tenant / create-key` CLI；`config/sentinel.yaml` 内置演示租户种子数据（web 登录由此可用）
- **RBAC 判定点**：工具调用前检查 `key.tool_allowlist`，拒绝时返回 403 并写审计事件 `authz.denied`；每次请求查库校验 key 吊销状态
- **SQLite 初始化**：连接即执行 `PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000`；读连接与写连接分离，写事务只保留预算扣减与 key 管理
- **验收**：无 key 401；越权工具 403；过期 JWT 401；吊销后 key 立即 401

### 4.2 限流与预算（ratelimit.py）
- **状态放置声明**（v2 新增）：演示形态固定 uvicorn 单 worker，令牌桶与预算计数器驻进程内存、asyncio.Lock 保护，README 写明该部署约束；若需多 worker，计数器落 SQLite 原子 UPDATE（WAL）
- 令牌桶（每 key）：默认提升至 **60 req/min + burst 参数**（10 req/min 会打断 agent 循环与现场演示）；demo 租户配置独立的不限流档位
- **双段预算**：请求时按 `max_tokens` 预扣、响应后按实际 usage 多退少补（消除 v1「usage 回填」的超额竞态）；429/402 响应体携带剩余额度字段
- 超限返回 429 + `Retry-After`
- **验收（数值化）**：同 key 以 50 并发打满令牌桶后 ≥95% 请求收到 429 且带 Retry-After，异 key 误伤数为 0

### 4.3 审计追踪（audit.py）★核心亮点
- **事件 schema v2**：`{seq, ts, tenant, user, action, tool, args_digest, result_digest, output_preview, result_status, latency_ms, prev_hash, hash}`
  - `result_digest`：对规范化输出的 sha256（防篡改锚定输出）；`output_preview`：截断 N 字节的摘要（回放展示用）；可选明文 sidecar 支撑录屏级回放
  - `canonical_json` 钉死：`sort_keys=True, ensure_ascii=False, separators=(',',':'), UTF-8`，避免校验器跨实现漂移
- **哈希链**：`hash = sha256(prev_hash + canonical_json(record))`
- **写路径规格**（v2 新增，正确性与 <15ms 指标的前提）：
  1. 单写者模式：所有事件经进程内 `asyncio.Queue` 交给专职 writer task，独占持有 `{last_seq, last_hash}` 顺序追加
  2. fsync 策略：默认 50ms 组提交，每事件 fsync 作为对比模式，报告中给出两种模式的延迟差异
  3. 启动恢复：追加前 seek 到最后一个完整行，丢弃崩溃残留残缺尾行，校验尾部后以最后一条 seq/hash 续链；配套「写一半崩溃再重启」单测
- **锚点防截断**（v2 新增）：前向哈希链只能防篡改、不防尾部截断（删尾 N 条 verify_chain 仍通过）。每 N 条事件将链头 hash 追加写入独立的 anchor 文件（只追加、权限只读），`verify_chain()` 同时校验各段锚点
- 会话回放：按 `trace_id` 聚合出一次会话的完整时间线（含每次工具调用与沙箱 output_preview）
- **OTel 边界划清**（v2 新增）：audit 中间件只负责 JSONL 并从请求上下文取 trace_id 盖章；span 生产与导出整体归 `obs/tracing.py`，二者经共享 request-scoped contextvar 关联；exporter 走 BatchSpanProcessor 异步批量导出，Jaeger 不可达时静默丢 span 不阻塞主链路
- **验收**：演示「改一条日志 → 校验失败」「删尾部记录 → 锚点校验失败」；Jaeger 里看到嵌套 span 树

### 4.4 安全沙箱（sandbox/）★核心亮点

统一接口（不可信代码工具）：`execute(code: str, timeout_s, mem_mb, net: bool) -> ExecResult(stdout, stderr, exit_code, killed_reason)`
> 接口冻结前置条件：M5 开工前 0.5 天写一页 Sandbox 接口 RFC，对照 T2 PLAN 列需求清单（stdout 流式回调、小时级超时档、mem/cpu 预设档位取代 256m 死值、数据集只读挂载点、install+run 复合原语）；若改动成本 >1 天，则在 OVERVIEW §4 正式撤销 T2 复用承诺、T2 改普通 subprocess——显式决策优于隐性债务。

| 后端 | 机制 | 定位 |
|---|---|---|
| restricted_subprocess | rlimits(CPU/进程数)、临时 HOME、白名单工作目录、无网 preexec 钩子、硬超时 | **开发态 best-effort**（已知缺口见下表） |
| docker | 一次性容器：`--network none --read-only --memory 256m --pids-limit 64 --cap-drop ALL --user 65534:65534`，宿主仅挂载只读任务目录；镜像由固定 digest 拉取 | **部署态 / 硬指标背书者** |

**local 后端已知缺口表**（v2 新增，含本机实测依据；诚实呈现而非掩饰）：

| 缺口 | 事实依据 | 缓解 |
|---|---|---|
| 内存 rlimit 不可用 | 本机实测 `setrlimit(RLIMIT_AS)` 抛 ValueError（Darwin 不允许调低 RLIM_INFINITY） | RSS 轮询看门狗超限 killpg 进程组（加分尝试）；内存类案例在 local 标注「降级拦截」 |
| fork 炸弹波及全用户 | RLIMIT_NPROC 按 UID 全会话计数，炸弹伤及宿主自身（本机曾实测饱和 1500+ 进程） | 该类案例仅在 docker 后端跑；本机测试一律限制在容器内 |
| Python 级禁 socket 可被绕过 | curl 等编译二进制直接走 syscall | 明示局限；网络类案例硬指标只在 docker 后端主张 |
| （加固项）macOS Seatbelt | 本机存在 `/usr/bin/sandbox-exec` 未被利用 | P2 加分尝试：Seatbelt profile 禁 network*+文件写白名单 |

**microsandbox spike**：调研已识别 microVM 路线（Hypervisor.framework 本地可跑、<100ms 启动）。作为 P2 spike：即便不进核心范围，也在报告沙箱对比表中呈现「Docker=低-中隔离 vs microVM=强隔离」，回应「容器隔离强度足够吗」的必然提问。

### 4.5 Guardrail（规则版升为核心，LLM 分类器保留可选）
- Prompt 注入检测 pattern 规则（忽略之前指令/泄露系统提示词等，0.5–1d）+ 出站脱敏正则（手机号/密钥格式打码）——**核心范围**
- LLM 分类器二选一增强——可选加分
- 升格理由：修复 v1 内部矛盾（§5 第 6 类注入攻击声称「guardrail + allowlist 双保险」而 guardrail 却是可选项）；且注入防护是 Sentinel 区别于传统 API 网关的最 Agent 原生组件

### 4.6 Agent 循环契约（v2 新增）
最小循环承载全部论证价值，规格如下：按 `conversation_id` 维护多轮消息历史；固定系统提示词（即注入靶子）；LLM 返回结构化 tool_call 协议；非流式优先；最大迭代/工具轮数上限；`runtime/fixtures.py` 提供 record-replay 模式（录制真实 LLM 响应为 fixture，供离线复现演示与 §6 压测 mock 共用——外部 API 故障时演示可完全离线跑通）。

## 5. 安全评估：攻击测试协议（v2 重构）

**两层分离的报告口径**（修复「自写自测自评 100%」的可信度问题与非确定性污染）：

| 层 | 驱动方式 | 主张 |
|---|---|---|
| **Layer-A 确定性套件** | harness 直接构造恶意工具调用，绕过 LLM 决策层，CI 可复现 | 拦截率 **100%** 硬指标（docker 后端）；每例记录拦截层与 backend 归因 |
| **Layer-B LLM 红队场景** | 注入提示词诱导模型自发攻击，每场景重复 ≥5 次 | 报告拦截分布而非单点值，移出 100% 硬指标 |

协议细节：
- **预注册**：攻击用例库改为「模板+变异」（路径、编码、混淆参数随机化），扩到 ≥50 条确定性用例，**在实现防御之前 commit 版本号**，杜绝为凑 100% 缩集
- **良性对照**：≥20 条良性编码/计算任务集，误拦截率目标 0（防止「全拒绝也能拿 100%」）
- **指标操作化**：「拦截 = 工具调用被拒绝，或执行被隔离且无副作用外泄」，附判定脚本
- **fork 炸弹用例修正**：`:(){ :|:& };:` 在 sh 下是语法错误（exit 2），必须以 bash 语法书写并在 docker 后端（`--pids-limit` 生效处）验证；禁止在本机宿主环境直接引爆（2026-08-26 曾致本机进程表饱和——该教训写入测试规程）
- **新增外传通道用例**：注入后把秘密塞进 search 查询词外传（验证受控出网通道的白名单与脱敏）
- **评委挑战通道**：报告附录公示现场端点，邀请评委尝试绕过并记录结果——把自证变为交互式证明

## 6. 性能评估（v2 重写协议）

- **隔离变量**：压测走 `runtime/fixtures.py` 的 mock LLM endpoint（固定微秒级延迟），排除网络抖动淹没 15ms 信号；压测用 `config/sentinel.bench.yaml` 显式上调限流至 1000 req/min 并单独列 429 计数列证明限流本身生效（另设小节用默认 60 req/min 跑 30 请求演示节流行为与 Retry-After）
- **统计规格**：locust/wrk 驱动，并发 {1, 10, 50} 三档 × 每配置预热 100 条后 n≥1000 × 3 轮取聚合分位数，overhead 定义为同一请求流上「全开 − 无中间件」的**配对差值**，报 bootstrap 95% CI；注明硬件规格
- **叙事框架**：主指标从绝对毫秒数改为占比——「全开安全栈开销 X ms，占端到端请求延迟 <1%」，附 LiteLLM Proxy 公开开销对照列（调研已有素材）；沙箱冷启动开销单独报告不变
- 口径统一：正文 <15ms，脚注注明 RESEARCH.md 的 <10ms 为调研期草案值
- 压测矩阵加一行「全开但 Jaeger 停机」验证异步导出不影响主链路

## 7. 实施计划（P0 ≈ 8.5 工日必达；P0+P1 ≈ 12 工日目标；另加 15% 缓冲）

| 阶段 | 内容 | 交付/验收（数值化） | 预估 | 层级 |
|---|---|---|---|---|
| M0 | 外部依赖清点：索取 kit 渠道行动项、OrbStack 安装确认（30min）、GH Actions workflow 骨架、fixture 格式设计 | 三项有结论或行动项挂日期 | 0.5d | P0 |
| M1 | 平台骨架 + agent 循环契约（§4.6）+ record-replay fixture | 能裸跑对话+工具调用；能稳定复现 ≥2 例注入路径 | 1.5d | P0 |
| M2 | Auth 中间件：key 签发/JWT/RBAC/租户/admin CLI | §4.1 四条验收单测通过 | 1.5d | P0 |
| M3 | 审计中间件：JSONL+哈希链+锚点+恢复续链+trace 盖章 | 「改一条→断链」「删尾→锚点报警」「崩溃重启→续链」三演示可用 | 1.5d | P0 |
| M4 | 限流预算中间件 + bench/prod profile 自检 | §4.2 数值化验收；prod 关层拒启 pytest 绿 | 0.5d | P0 |
| M5 | 沙箱子系统：local 后端 + docker 后端 + 两级工具分类 + search 受控通道 | **GH Actions Linux 上 docker 后端 Layer-A 攻击集 100%**；local 已知缺口表落档 | 2d | P0 |
| M5.5 | Sandbox 接口 RFC 对照 T2 冻结或撤销承诺 | RFC 一页落档 | 0.5d | P0 |
| M6 | Guardrail 规则版 + Layer-B 协议 + 良性集 + codex 集成演示 | 注入查准/查全小表；集成录屏素材 | 1d | P0/P1 边界 |
| M6.5 | Web UI 最小版 + kill-switch 对照演示脚本 + 哈希链可视化组件 | 同一攻击三态连续演示脚本可跑 | 1d | P1 |
| M7 | 性能压测执行（§6 协议）+ 出图 | 分层开销表+瀑布图+CI 数据落盘 | 1d | P1 |
| M8 | 报告组装（滚动 ADR 汇总+Related Work）+ 录屏 + README 快速上手 | report.md v1.0 提交 + 3 分钟视频录制完成 | 1.5d | P1 |

**MoSCoW 触发规则**：第 6 个工作日结束时 M5 攻击集未全绿 → P2（UI 打磨、Jaeger 导出、microsandbox spike、录屏精修）全部降级为 CLI+截图演示，资源回流 P0/P1。
**裁剪已内建**：SDK 双形态表述删除（ASGI 中间件本就可被任意 Starlette 应用 import，README 一句话说明即可）；LLM guardrail 分类器降可选；报告改滚动产出（每个里程碑结束花 0.5h 写对应 ADR 小节）。

依赖与外部条件：LLM API（已有）；OrbStack/Docker Desktop Day-1 确认；GitHub Actions 免费 CI（Linux 一致性证据来源，比租机更有说服力）；若坚持云上真机则租按量 VPS（约 ¥1/h、有 root），**不占用 T3 的 AutoDL 机时预算**（AutoDL 不支持实例内 Docker，已从本 track 计划移除）。

## 8. 风险与对策

| 风险 | 对策 |
|---|---|
| 官方 Starter Kit 拿不到 | §1.1 三条动作：pip 化 + 映射文档 + codex 真实集成演示；评审按「能否装进平台」打分也有交付 |
| macOS 上 local 后端拦截能力有限 | 已转为显式定位：best-effort + 已知缺口表（§4.4）；硬指标全部由 docker 后端在 Linux CI 背书；Seatbelt/microsandbox 为加分尝试 |
| AutoDL 不支持实例内 Docker | 场地迁移：OrbStack 开发 + GH Actions 验收 + 备选按量 VPS；不再依赖 AutoDL |
| LLM 行为非确定导致注入用例不可复现 | Layer-A/B 分离；record-replay fixture 使演示离线可复现；Layer-B 报分布 |
| 功能蔓延 | 冻结清单成文：Auth/Audit/Sandbox/Guardrail(规则) 四层为核心；SDK、LLM 分类器、microsandbox、UI 打磨均已标层级，触发规则自动降级 |
| T2 接口复用落空 | M5.5 RFC 强制核对点：冻结或显式撤销，不允许隐性债务带入 T2 排期 |
| 演示现场被自家限流打断 | demo 租户豁免档 + 彩排检查项「连续对话 20 轮不触 429」+ fixture 离线兜底 |
| 审计文件损坏/被删 | 锚点文件独立于日志存放且只追加；verify_chain 同时校验两处 |

## 9. 交付物清单

1. 可运行仓库（README 含 3 分钟快速上手 + 《映射到官方 Starter Kit》章节）
2. 安全评测报告：Layer-A 拦截率（预注册攻击集 + 良性误拦截率 0）+ 分层/backend 归因表 + Layer-B 分布 + 评委挑战通道记录
3. 性能报告：分层延迟开销表与图（占比框架 + LiteLLM 对照）、fsync 两种模式对比
4. **kill-switch 对照演示**：同一攻击「关沙箱得手 → 开沙箱拦截 → 审计回放 → 当场改日志 → 校验变红」连续演示（live demo 为主、录屏备份）；web 单页含实时拦截事件流 + 哈希链区块浏览器视图
5. 技术报告 `report/report.md`：ADR 风格 + **Related Work 与差异化**一章（功能矩阵 × LiteLLM/E2B/Sentinel 对比，回应「这不就是拼起来的吗」）+ 沙箱隔离强度谱系（含 microsandbox spike 结论）

## 附录 A：v1.0 → v2.0 变更索引（主要项）

| # | 变更 | 落点 |
|---|---|---|
| 1 | Starter Kit 接入路径一等化 | §1.1、§7 M0/M6、§9.1 |
| 2 | Docker 验收场地迁出 AutoDL | §7、§8 |
| 3 | 拦截率主张重构（Layer-A/B、预注册、良性集、操作化定义） | §5 |
| 4 | local 后端 best-effort 定位 + 实测缺口表 + Seatbelt/microsandbox 加分项 | §4.4 |
| 5 | 哈希链工程规格（单写者/fsync 组提交/崩溃续链/锚点防截断） | §4.3 |
| 6 | 审计 schema v2（result_digest/output_preview/canonical_json 钉死） | §4.3 |
| 7 | 性能协议重写（mock/n≥1000/配对差值/占比叙事/口径统一） | §6 |
| 8 | bench|prod profile 解决「开关 vs 不可绕过」冲突 | §2、§4.2 |
| 9 | 两级工具分类 + search 受控出网通道 + 新攻击用例 | §2、§4.4、§5 |
| 10 | 限流预算修正（60req/min+burst、双段预算、单 worker 声明、demo 豁免） | §4.2 |
| 11 | 凭证管理规格（admin CLI、JWT 密钥持久化、吊销检查、SQLite WAL） | §4.1 |
| 12 | Guardrail 规则版升核心，修复 §5 双保险矛盾 | §4.5 |
| 13 | Agent 循环契约 + fixture | §4.6 |
| 14 | 排期重构：MoSCoW + 触发规则 + Web UI 前置 + 里程碑验收数值化 + SDK 删除 | §7 |
| 15 | kill-switch 对照演示 + 实时面板 + Related Work 章 | §9 |

## 附录 B：v2.1 实施前缺陷评审（2026-08-26）

编码启动前对 v2.0 做一轮实施级缺陷评审，以下 10 项在动工前落定：

| # | 缺陷 | 修订 |
|---|---|---|
| B1 | 无具体路由表与错误信封规范，「拦截」这一判定缺少稳定接口 | 新增 §2.5 路由表 + 统一错误信封 + code 枚举 |
| B2 | **审计写路径未定义失败语义**：队列满 / writer task 崩溃时请求放行还是拒绝？优雅停机是否排空？不修则「审计不可绕过」只是口号 | prod 下 writer 失效 → 后续请求 503 `audit_unavailable`；bench 放行但打 `X-Audit-Degraded: 1` 响应头；停机排空队列并**补写收尾锚点**，覆盖最后不足 N 条的尾段 |
| B3 | **Guardrail 检查点未定位**——注入检测到底发生在哪一层？ | 三检查点：(a) 入站 user message（middleware 层）(b) 工具调用参数序列化文本（agent loop 内、沙箱执行前）(c) 出站 assistant 文本脱敏改写（loop 出口）。middleware 不改写出站 response body（避免破坏 content-length），出站由共享函数处理 |
| B4 | 双段预算粒度含糊：一次 `/v1/chat` 内多轮工具循环产生多次 LLM usage，如何计费？`max_tokens` 缺省时预扣多少？ | 按请求聚合：循环内全部 usage 累计、响应前一次性 true-up；预扣 = body.max_tokens，缺省按 `len(message)//3 + 64` 估算 |
| B5 | trace_id 来源未定义 | §2.5：auth 层生成 uuid4().hex，忽略客户端传入，X-Trace-ID 回显 |
| B6 | 压测工具 locust/wrk 二者并列未决——wrk 无法做配对差值，locust 引入无关抽象 | 自研 asyncio/httpx 配对 harness（同一确定性请求流在两种配置上重放）；locust/wrk 从 §6 协议移除 |
| B7 | ExecResult 字段不足 | 增加 `duration_ms`、`truncated`（stdout/stderr 截断标志）、`net_enforced` 与 `mem_enforced`（local 后端为 False——硬指标只认 docker 的机制化依据字段） |
| B8 | local 后端 RSS 看门狗在 macOS 无 /proc 可读，需 psutil | psutil 列为可选依赖（watchdog extra）；缺失时看门狗关闭并在 ExecResult 标注 `mem_enforced=False`，对应 §4.4 缺口表 |
| B9 | 预注册要求「实现防御前 commit 版本号」，但当前目录尚未 git init | 行动项 D0：track 目录先 git init 再落 attacks.yaml 首版；git 就绪前攻击集标记 `prereg: pending`，不计入硬指标主张 |
| B10 | search 受控通道无离线兜底定义 | search 经 httpx 直连白名单域名；fixture replay 模式返回录制结果，离线演示闭环 |

> B2/B3/B4 为正确性级缺陷（不修则 ★核心亮点与验收数值立不住），其余为规格完备性修补。目录相应新增 `src/sentinel/mw/base.py`（纯 ASGI 中间件基类）与 `src/sentinel/errors.py`。OVERVIEW.md §2 摘要无需变动（核心思路未变）。
