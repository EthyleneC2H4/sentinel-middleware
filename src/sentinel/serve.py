"""服务入口：读取配置并启动网关。

用法：
    export SENTINEL_JWT_SECRET=$(openssl rand -hex 32)
    uv run python -m sentinel.serve --config config/sentinel.yaml --port 8000

实现说明：create_app 是协程（auditor 写者任务等需在运行循环内创建），
_LazyApp 在首个 scope（含 lifespan）到达时才在**当前运行循环**内构建一次，
避免 asyncio.run 预建导致写者任务绑定到已关闭的循环。
"""
from __future__ import annotations

import argparse


class _LazyApp:
    def __init__(self, cfg_path: str) -> None:
        self._cfg_path = cfg_path
        self._app = None

    async def _ensure(self):
        if self._app is None:
            from sentinel.config import load_config
            from sentinel.gateway.app import create_app

            self._app = await create_app(load_config(self._cfg_path))
        return self._app

    async def __call__(self, scope, receive, send) -> None:
        app = await self._ensure()
        await app(scope, receive, send)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sentinel 网关服务入口")
    ap.add_argument("--config", default="config/sentinel.yaml")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args(argv)

    import uvicorn

    uvicorn.run(_LazyApp(args.config), host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
