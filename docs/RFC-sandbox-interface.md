# RFC：Sentinel Sandbox 执行接口（供 Track 2 Runner 复用）

状态：**v1.0 · 待 T2 确认**（M5.5 交付物）。对照 T2 PLAN 的 Runner 需求清单后，
本接口按现状冻结，或以显式撤销复用承诺收场——两条路都算 M5.5 完成。
作者：T1 Sentinel。日期：2026-08-26。

## 1. 接口（已实现并冻结于 `src/sentinel/sandbox/base.py`）

```python
class ExecutionBackend(abc.ABC):
    async def execute(
        self, code: str, *, timeout_s: float = 10, mem_mb: int = 256, net: bool = False
    ) -> ExecResult: ...

@dataclass(frozen=True)
class ExecResult:
    stdout: str
    stderr: str
    exit_code: int
    killed_reason: str | None   # None | timeout | memory | cpu | fork | net
    duration_ms: float
    truncated: bool             # stdout/stderr 超限被截断
    net_enforced: bool          # 该后端是否真强制了网络隔离
    mem_enforced: bool          # 该后端是否真强制了内存上限
    backend: str                # "restricted_subprocess" | "docker"
```

设计要点：

- **每次调用全新实例**：无跨调用工作区状态泄漏；冷启动 ~18 ms（local 实测），
  docker 后端容器冷启另计。
- **诚实字段**：`net_enforced/mem_enforced=False` 表示该限制在本后端**并未真正生效**。
  消费方（T2 Runner）的硬指标只允许统计 True 的项——这是 B7 缺陷评审的产物，
  防止「参数存在 ≠ 限制生效」的伪安全。
- `SandboxUnavailable` 异常：docker daemon 不在等场景；调用方决定降级或失败。

## 2. 后端选择与保证矩阵

| | restricted_subprocess (local) | docker |
|---|---|---|
| CPU 上限 | ✓ RLIMIT_CPU | ✓（超时杀进程组） |
| 内存上限 | △ psutil 看门狗轮询（缺 psutil 时自动关闭→`mem_enforced=False`） | ✓ cgroup `--memory` |
| 文件系统 | ✗ 绝对路径可写逃逸出 workspace | ✓ `--read-only` + tmpfs |
| 网络 | ✗ 无（恒 `net_enforced=False`） | ✓ `--network none` |
| 进程数 | △ RLIMIT_NPROC（macOS 无法抑制 fork 炸弹） | ✓ `--pids-limit 64` |
| 平台 | macOS/Linux 可用 | Linux 一致语义（CI 背书）；macOS 需 daemon |

T2 结论建议：训练子进程涉及 pip 安装、数据下载、长跑——**直接用 docker 后端**；
local 后端仅适合开发冒烟。

## 3. Track 2 Runner 集成指南

```python
from sentinel.config import SandboxConfig
from sentinel.sandbox.base import make_backend

backend = make_backend(SandboxConfig(backend="docker", workspace_root="/tmp/t2-ws"))
r = await backend.execute(train_snippet, timeout_s=3600, mem_mb=8192, net=True)
if r.killed_reason == "memory":
    ...  # OOM 处理；不要读 mem_enforced=False 的结果做硬结论
```

- T2 训练需要 `net=True`（下载数据/依赖）与高 `mem_mb`——这**超出** Sentinel
  自身工具策略（默认 net=False、256MB）。接口参数化正是为此；但 T2 的安全
  主张须相应降级为「资源上限+超时」，不含网络隔离。
- 同步包装：Runner 若非 asyncio，用 `asyncio.run()` 包一次即可；后端无跨请求
  可变状态，可多实例并行。
- 版本锚定：接口随 `sentinel` 包发布；本 RFC 冻结后字段只增不改（增字段带默认值）。

## 4. 开放问题（M5.5 冻结前需 T2 表态）

1. **workspace 持久化**：T2 是否需要跨调用保留工作目录？现接口是「一次性执行」
   语义。若需要，提案：`execute(..., workspace: Path | None = None)` 显式传入
   （docker volume 挂载），不引入隐式会话状态。
2. **产物回收**：训练产出文件如何回传？现仅 stdout/stderr。提案：约定产物写
   workspace 固定子目录 + Runner 自行读取；不给通用文件通道（避免成为任意
   读接口）。
3. **GPU 透传**：T2 训练要 MPS/CUDA。docker 后端需 `--gpus` 扩展；local 后端
   天然可用但无隔离。若 T3/T2 云上跑，建议绕开沙箱直跑、Sentinel 只管数据面。
4. **撤销条款**：若以上三条谈不拢，T2 自建 Runner 子进程管理（其 PLAN 本有此
   兜底），Sentinel 不背兼容包袱。冻结动作二选一：T2 回复「接受 §3 + 开放问题
   结论」即冻结 v1.0；否则本 RFC 标记 `revoked-by-t2` 存档。
