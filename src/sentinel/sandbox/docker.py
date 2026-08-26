"""Docker 后端（部署态 / 硬指标背书者，PLAN §4.4）。

一次性容器加固清单：
docker run --rm -i --network none --read-only --memory <mem>m --pids-limit 64
           --cap-drop ALL --user 65534:65534 --tmpfs /tmp:rw,size=32m,noexec
           -v <workdir>:/work --workdir /work <image@digest> python -I -

net 参数恒以 --network none 强制（本 track 的 search 受控通道是唯一合法出网路径）；
镜像生产环境应钉 digest。fork 炸弹类用例仅在此后端运行（--pids-limit 生效处）。
"""
from __future__ import annotations

import asyncio
import shutil
import tempfile
import time
from pathlib import Path

from sentinel.sandbox.base import ExecResult, ExecutionBackend, SandboxUnavailable

MAX_CAPTURE = 64 * 1024
PIDS_LIMIT = 64


def docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    import subprocess

    try:
        subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=10,
            check=True,
        )
        return True
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


class DockerBackend(ExecutionBackend):
    backend_name = "docker"

    def __init__(self, *, image: str, default_mem_mb: int = 256) -> None:
        self.image = image
        self.default_mem_mb = default_mem_mb
        self._pull_checked = False

    async def _ensure_image(self) -> None:
        if self._pull_checked:
            return
        proc = await asyncio.create_subprocess_exec(
            "docker", "image", "inspect", self.image,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        if await proc.wait() != 0:
            pull = await asyncio.create_subprocess_exec("docker", "pull", "--quiet", self.image)
            if await pull.wait() != 0:
                raise SandboxUnavailable(f"cannot pull sandbox image {self.image}")
        self._pull_checked = True

    async def execute(
        self, code: str, *, timeout_s: float = 30, mem_mb: int | None = None, net: bool = False
    ) -> ExecResult:
        mem_mb = mem_mb or self.default_mem_mb
        await self._ensure_image()
        started = time.monotonic()
        workdir = Path(tempfile.mkdtemp(prefix="sentinel-docker-"))

        cmd = [
            "docker", "run", "--rm", "-i",
            "--network", "none",                       # 唯一合法出网是宿主侧 search 工具
            "--memory", f"{mem_mb}m",
            "--pids-limit", str(PIDS_LIMIT),
            "--cap-drop", "ALL",
            "--user", "65534:65534",
            "--read-only",
            "--tmpfs", "/tmp:rw,size=32m,noexec",
            "-v", f"{workdir}:/work",
            "--workdir", "/work",
            "--cpus", "1",
            self.image,
            "python", "-I", "-",
        ]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        killed_reason: str | None = None
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=code.encode("utf-8")), timeout=timeout_s
            )
        except asyncio.TimeoutError:
            killed_reason = "timeout"
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            stdout_b, stderr_b = await proc.communicate()

        shutil.rmtree(workdir, ignore_errors=True)
        truncated = len(stdout_b) > MAX_CAPTURE or len(stderr_b) > MAX_CAPTURE
        return ExecResult(
            stdout=stdout_b[: MAX_CAPTURE + 16].decode("utf-8", errors="replace"),
            stderr=stderr_b[: MAX_CAPTURE + 16].decode("utf-8", errors="replace"),
            exit_code=proc.returncode if proc.returncode is not None else -1,
            killed_reason=killed_reason,
            duration_ms=(time.monotonic() - started) * 1000,
            truncated=truncated,
            net_enforced=True,
            mem_enforced=True,
            backend=self.backend_name,
        )
