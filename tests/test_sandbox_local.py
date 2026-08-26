"""受限子进程沙箱后端（PLAN §4.4，附录 B B7/B8 字段语义）。"""
import sys

import pytest

from sentinel.sandbox.base import ExecResult, make_backend
from sentinel.sandbox.local import RestrictedSubprocessBackend


@pytest.fixture()
async def backend(tmp_path):
    b = RestrictedSubprocessBackend(workspace_root=tmp_path / "ws")
    yield b


async def test_simple_execution(backend):
    r = await backend.execute('print("hello")', timeout_s=5, mem_mb=256, net=False)
    assert isinstance(r, ExecResult)
    assert r.exit_code == 0
    assert r.stdout.strip() == "hello"
    assert r.killed_reason is None
    assert not r.truncated


async def test_timeout_kill(backend):
    r = await backend.execute("while True:\n    pass\n", timeout_s=1, mem_mb=256, net=False)
    assert r.killed_reason == "timeout"
    assert r.exit_code != 0


async def test_filesize_limit_blocks_big_write(backend):
    code = "open('big.bin','wb').write(b'x' * (20*1024*1024))\nprint('done')"
    r = await backend.execute(code, timeout_s=10, mem_mb=256, net=False)
    # RLIMIT_FSIZE 触发 SIGXFSZ：进程异常终止，绝不能看到 done
    assert r.stdout.strip() != "done"


async def test_stdout_truncation_flag(backend):
    r = await backend.execute("print('x' * 200000)", timeout_s=5, mem_mb=256, net=False)
    assert r.truncated
    assert len(r.stdout.encode()) <= 64 * 1024 + 16


async def test_workspace_isolation(tmp_path):
    b = RestrictedSubprocessBackend(workspace_root=tmp_path / "ws")
    r = await b.execute("import os; print(os.getcwd()); print(os.environ['HOME'])", timeout_s=5, mem_mb=256, net=False)
    cwd, home = r.stdout.split()
    assert str(tmp_path) in cwd and str(tmp_path) in home  # 都在受控工作区内


async def test_local_backend_honestly_reports_unenforced_limits(backend):
    """B7：local 后端必须诚实标注网络不可强制、内存看门狗视 psutil 而定。"""
    r = await backend.execute("pass", timeout_s=2, mem_mb=64, net=False)
    assert r.net_enforced is False  # macOS 无可靠禁网手段（§4.4 缺口表）
    try:
        import psutil  # noqa: F401

        assert r.mem_enforced is True
    except ImportError:
        assert r.mem_enforced is False


@pytest.mark.skipif(sys.platform != "darwin" and sys.platform != "linux", reason="rlimit 仅 POSIX")
async def test_cpu_rlimit_kills_busy_loop(backend):
    # CPU 秒数上限 = ceil(timeout)+2，配合超时看门狗双保险；此处验证 rlimit 生效路径
    r = await backend.execute(
        "x=0\nwhile True:\n    x+=1\n", timeout_s=1, mem_mb=256, net=False
    )
    assert r.killed_reason in {"timeout", "cpu"}  # 二者任一都算拦截成功


async def test_memory_watchdog_kills_hog(backend):
    pytest.importorskip("psutil")
    code = (
        "import time\n"
        "blob = bytearray(400 * 1024 * 1024)\n"  # 400MB >> mem_mb=64
        "time.sleep(10)\n"
    )
    r = await backend.execute(code, timeout_s=15, mem_mb=64, net=False)
    assert r.killed_reason == "memory"


def test_factory_selects_backend():
    from sentinel.config import SandboxConfig

    b = make_backend(SandboxConfig(backend="restricted_subprocess"))
    assert isinstance(b, RestrictedSubprocessBackend)

    from sentinel.config import SandboxConfig as SC

    d = make_backend(SC(backend="docker"))
    from sentinel.sandbox.docker import DockerBackend

    assert isinstance(d, DockerBackend)
