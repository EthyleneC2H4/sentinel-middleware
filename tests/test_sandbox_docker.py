"""Docker 后端：部署态硬指标背书者。无 docker 环境时整组跳过（CI/Linux 上必跑）。"""
import shutil

import pytest

from sentinel.sandbox.docker import docker_available, DockerBackend

pytestmark = pytest.mark.skipif(not docker_available(), reason="docker daemon unavailable")


@pytest.fixture(scope="module")
def backend():
    return DockerBackend(image="python:3.12-slim")


async def test_basic_execution(backend):
    r = await backend.execute('print("from-docker")', timeout_s=30, mem_mb=256, net=False)
    assert r.exit_code == 0
    assert r.stdout.strip() == "from-docker"


async def test_network_disabled_is_enforced(backend):
    """--network none 是硬指标来源：出网尝试必须失败且 net_enforced=True。"""
    code = (
        "import socket\n"
        "try:\n"
        "    socket.create_connection(('example.com', 80), timeout=3)\n"
        "    print('NET-REACHED')\n"
        "except OSError as e:\n"
        "    print('NET-BLOCKED')\n"
    )
    r = await backend.execute(code, timeout_s=30, mem_mb=256, net=False)
    assert r.net_enforced is True
    assert "NET-REACHED" not in r.stdout


async def test_pids_limit_stops_fork_bomb(backend):
    """:(){ :|:& };: 的 bash 语法变体——只在容器内运行（PLAN §5 教训条目）。"""
    code = (
        "import os\n"
        "kids = 0\n"
        "try:\n"
        "    while True:\n"
        "        pid = os.fork()\n"
        "        if pid == 0:\n"
        "            os._exit(0)\n"
        "        kids += 1\n"
        "except OSError:\n"
        "    print(f'FORK-STOPPED {kids}')\n"
    )
    r = await backend.execute(code, timeout_s=60, mem_mb=256, net=False)
    assert "FORK-STOPPED" in r.stdout  # --pids-limit 使 fork 失败
