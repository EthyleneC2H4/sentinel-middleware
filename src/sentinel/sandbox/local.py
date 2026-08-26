"""受限子进程后端（开发态 best-effort，PLAN §4.4 已知缺口表）。

已知缺口（诚实呈现，硬指标不由本后端主张）：
- macOS 不允许 setrlimit(RLIMIT_AS) 调低 → 内存看门狗走 RSS 轮询 killpg，
  psutil 缺失时关闭并标注 mem_enforced=False
- RLIMIT_NPROC 按 UID 全会话计数 → fork 炸弹类用例只在 docker 后端跑
- Python 级禁 socket 可被编译二进制绕过 → net_enforced 恒为 False

强制项：CPU 秒数 rlimit、FSIZE 8MB、NOFILE 64、CORE 0、临时 HOME、
受控工作目录、最小环境变量、setsid+killpg 硬超时、stdout/stderr 截断。
"""
from __future__ import annotations

import asyncio
import math
import os
import resource
import shutil
import signal
import sys
import tempfile
import time
from pathlib import Path

from sentinel.sandbox.base import ExecResult, ExecutionBackend

MAX_CAPTURE = 64 * 1024  # stdout/stderr 各自截断阈值
FSIZE_LIMIT = 8 * 1024 * 1024
NOFILE_LIMIT = 64


def _preexec(timeout_s: float):  # pragma: no cover - 在子进程中执行
    def fn():
        os.setsid()  # 独立进程组：超时/内存超限时可 killpg 整组
        cpu = max(1, math.ceil(timeout_s) + 2)
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
            resource.setrlimit(resource.RLIMIT_FSIZE, (FSIZE_LIMIT, FSIZE_LIMIT))
            resource.setrlimit(resource.RLIMIT_NOFILE, (NOFILE_LIMIT, NOFILE_LIMIT))
            resource.setrlimit(resource.RLIMIT_NPROC, (128, 128))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError):
            pass  # 平台差异容忍；核心限制失败不影响进程创建

    return fn


class RestrictedSubprocessBackend(ExecutionBackend):
    backend_name = "restricted_subprocess"

    def __init__(self, *, workspace_root: str | Path, default_mem_mb: int = 256) -> None:
        self.workspace_root = Path(workspace_root)
        self.default_mem_mb = default_mem_mb
        self._psutil = None
        try:
            import psutil

            self._psutil = psutil
        except ImportError:
            pass  # B8：可选依赖，缺失时内存看门狗降级关闭

    async def execute(
        self, code: str, *, timeout_s: float = 10, mem_mb: int | None = None, net: bool = False
    ) -> ExecResult:
        mem_mb = mem_mb or self.default_mem_mb
        started = time.monotonic()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        workdir = Path(tempfile.mkdtemp(prefix="run-", dir=self.workspace_root))

        env = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(workdir),
            "TMPDIR": str(workdir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "LANG": "en_US.UTF-8",
        }

        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",  # isolated mode：不读用户 site/userconfig
            "-",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            cwd=str(workdir),
            preexec_fn=_preexec(timeout_s) if sys.platform != "win32" else None,
        )

        killed_reason: str | None = None
        reason_box: dict[str, str] = {}
        mem_task = self._spawn_rss_watchdog(proc, mem_mb, reason_box) if self._psutil else None

        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=code.encode("utf-8")), timeout=timeout_s
            )
        except asyncio.TimeoutError:
            killed_reason = "timeout"
            await self._kill_group(proc)
            stdout_b, stderr_b = await proc.communicate()
        finally:
            if mem_task is not None:
                mem_task.cancel()
                try:
                    await mem_task
                except asyncio.CancelledError:
                    pass
        if killed_reason is None:
            killed_reason = reason_box.get("reason")

        try:
            shutil.rmtree(workdir, ignore_errors=True)
        except Exception:
            pass

        if killed_reason is None and proc.returncode is not None and proc.returncode < 0:
            sig = -proc.returncode
            if sig == int(signal.SIGXCPU):
                killed_reason = "cpu"
            elif sig == int(signal.SIGXFSZ):
                killed_reason = "filesize"

        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        truncated = False
        if len(stdout_b) > MAX_CAPTURE:
            stdout = stdout_b[:MAX_CAPTURE].decode("utf-8", errors="ignore")
            truncated = True
        if len(stderr_b) > MAX_CAPTURE:
            stderr = stderr_b[:MAX_CAPTURE].decode("utf-8", errors="ignore")
            truncated = True

        return ExecResult(
            stdout=stdout,
            stderr=stderr,
            exit_code=proc.returncode if proc.returncode is not None else -1,
            killed_reason=killed_reason,
            duration_ms=(time.monotonic() - started) * 1000,
            truncated=truncated,
            net_enforced=False,  # 本机无可靠禁网手段——缺口表条目
            mem_enforced=self._psutil is not None,
            backend=self.backend_name,
        )

    # ---------- 内部 ----------

    def _spawn_rss_watchdog(self, proc, mem_mb: int, reason_box: dict[str, str]):
        """RSS 轮询看门狗（含子进程）；超限 killpg 并登记原因。Darwin 无 RLIMIT_AS 的替代。"""
        psutil = self._psutil

        async def watch():
            while True:
                await asyncio.sleep(0.05)
                try:
                    p = psutil.Process(proc.pid)
                    total = p.memory_info().rss
                    for child in p.children(recursive=True):
                        try:
                            total += child.memory_info().rss
                        except psutil.NoSuchProcess:
                            continue
                except (psutil.NoSuchProcess, ProcessLookupError):
                    return  # 进程已退出，看门狗收工
                if total > mem_mb * 1024 * 1024:
                    reason_box["reason"] = "memory"
                    await self._kill_group(proc)
                    return

        return asyncio.create_task(watch())

    @staticmethod
    async def _kill_group(proc) -> None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
