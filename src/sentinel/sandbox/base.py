"""ExecutionBackend 抽象（PLAN §4.4 / 附录 B B7）。

统一接口（不可信代码工具）：execute(code, timeout_s, mem_mb, net) -> ExecResult。
接口冻结前置条件：M5.5 Sandbox 接口 RFC 对照 T2 PLAN 需求清单后冻结或显式撤销复用承诺。
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ExecResult:
    stdout: str
    stderr: str
    exit_code: int
    killed_reason: str | None = None  # None | timeout | memory | cpu | fork | net
    duration_ms: float = 0.0
    truncated: bool = False
    # 诚实字段：该后端实际强制了哪些限制——硬指标主张只认 True 的项
    net_enforced: bool = False
    mem_enforced: bool = False
    backend: str = "unknown"


class SandboxUnavailable(Exception):
    """沙箱后端不可用（如 docker daemon 未启动）。"""


class ExecutionBackend(abc.ABC):
    @abc.abstractmethod
    async def execute(
        self, code: str, *, timeout_s: float = 10, mem_mb: int = 256, net: bool = False
    ) -> ExecResult: ...


def make_backend(cfg) -> ExecutionBackend:
    """按配置构造后端。"""
    if cfg.backend == "docker":
        from sentinel.sandbox.docker import DockerBackend

        return DockerBackend(image=cfg.docker_image, default_mem_mb=cfg.default_mem_mb)
    if cfg.backend == "restricted_subprocess":
        from sentinel.sandbox.local import RestrictedSubprocessBackend

        return RestrictedSubprocessBackend(
            workspace_root=cfg.workspace_root, default_mem_mb=cfg.default_mem_mb
        )
    raise ValueError(f"unknown sandbox backend: {cfg.backend}")
